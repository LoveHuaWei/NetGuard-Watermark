// NetGuard single-file administrator installer (.NET 3.5 / C# 3).
// The eleven delivery files and their build-time SHA-256 manifest are managed
// resources. This wrapper only extracts, verifies and launches install.cmd;
// install.cmd remains the sole owner of service registration, autostart and ACLs.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace NetGuard.SingleFile
{
    public static class PayloadLayout
    {
        public const string ManifestResourceName = "NetGuard.Payload.payload.sha256";

        public static readonly string[] ExpectedPaths = new string[]
        {
            "install.cmd",
            "bin/WatermarkOverlay.exe",
            "bin/WatermarkOverlay.exe.config",
            "bin/WatermarkGuard.exe",
            "bin/WatermarkGuard.exe.config",
            "bin/WatermarkService.exe",
            "bin/WatermarkService.exe.config",
            "bin/_version.cmd",
            "bin/uninstall.cmd",
            "bin/diagnose.cmd",
            "bin/export_shots.cmd"
        };

        public static string ResourceName(string relativePath)
        {
            return "NetGuard.Payload." + relativePath.Replace('/', '.');
        }

        public static void ValidateResourceNames(string[] actual)
        {
            if (actual == null) throw new PayloadException("manifest resource enumeration is unavailable");
            Dictionary<string, bool> names = new Dictionary<string, bool>(StringComparer.Ordinal);
            for (int i = 0; i < actual.Length; i++)
            {
                if (names.ContainsKey(actual[i])) throw new PayloadException("duplicate manifest resource name");
                names.Add(actual[i], true);
            }
            int expectedCount = ExpectedPaths.Length + 1;
            if (names.Count != expectedCount)
                throw new PayloadException("manifest resource set must contain exactly eleven payloads and payload.sha256");
            if (!names.ContainsKey(ManifestResourceName)) throw new PayloadException("payload.sha256 resource is missing");
            for (int i = 0; i < ExpectedPaths.Length; i++)
                if (!names.ContainsKey(ResourceName(ExpectedPaths[i])))
                    throw new PayloadException("embedded resource is missing: " + ExpectedPaths[i]);
        }

        public static bool IsExpectedPath(string path)
        {
            for (int i = 0; i < ExpectedPaths.Length; i++)
                if (ExpectedPaths[i] == path) return true;
            return false;
        }
    }

    public interface IPayloadResourceSource
    {
        string[] GetResourceNames();
        Stream Open(string resourceName);
    }

    public interface IInstallerIdentity
    {
        bool IsAdministratorOrSystem();
    }

    public interface IInstallerEnvironment
    {
        string TempPath { get; }
        string ProgramFilesInstallDirectory { get; }
    }

    public interface IInstallerLauncher
    {
        int Launch(string installCmdPath, string arguments, string workingDirectory);
    }

    public sealed class AssemblyPayloadResources : IPayloadResourceSource
    {
        private readonly Assembly assembly;

        public AssemblyPayloadResources(Assembly assembly)
        {
            if (assembly == null) throw new ArgumentNullException("assembly");
            this.assembly = assembly;
        }

        public string[] GetResourceNames()
        {
            return assembly.GetManifestResourceNames();
        }

        public Stream Open(string resourceName)
        {
            Stream stream = assembly.GetManifestResourceStream(resourceName);
            if (stream == null) throw new FileNotFoundException("embedded payload resource is missing", resourceName);
            return stream;
        }
    }

    public sealed class WindowsInstallerIdentity : IInstallerIdentity
    {
        public bool IsAdministratorOrSystem()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                if (identity.User != null && identity.User.Value == "S-1-5-18") return true;
                WindowsPrincipal principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
        }
    }

    public sealed class InstallerEnvironmentException : Exception
    {
        public InstallerEnvironmentException(string message) : base(message) { }
    }

    public sealed class SystemInstallerEnvironment : IInstallerEnvironment
    {
        // Defined close-out code when the validated %TEMP% anchor is unusable.
        public const int TempPathUnusableExitCode = 24;

        // %TEMP% is the exact value templates/install.cmd:223 uses for
        // NetGuard_install.log, and the exact value the wrapper stage log must
        // use. The BCL temp helper is TMP-first (Win32 GetTempPath checks TMP
        // before TEMP): a push agent with TMP != TEMP would otherwise leave the
        // wrapper reading a different, possibly user-writable log than the
        // child install.cmd writes. This is a read-only validation; it creates
        // no ACL, registry, network or policy-cache writes.
        public string TempPath
        {
            get
            {
                string temp = Environment.GetEnvironmentVariable("TEMP");
                if (temp == null || temp.Length == 0)
                    throw new InstallerEnvironmentException("%TEMP% is missing");
                if (temp != temp.Trim())
                    throw new InstallerEnvironmentException("%TEMP% has leading or trailing whitespace");
                if (InstallerPaths.IsUncPath(temp))
                    throw new InstallerEnvironmentException("%TEMP% must be local");
                string full;
                try { full = Path.GetFullPath(temp); }
                catch (Exception ex)
                {
                    throw new InstallerEnvironmentException("%TEMP% cannot be canonicalized: " + ex.Message);
                }
                string root = Path.GetPathRoot(full);
                if (!Path.IsPathRooted(full) || root == null || root.Length != 3 || root[1] != ':' ||
                    InstallerPaths.IsUncPath(full))
                    throw new InstallerEnvironmentException("%TEMP% is not a local absolute directory");
                if (!Directory.Exists(full))
                    throw new InstallerEnvironmentException("%TEMP% directory does not exist");
                return full;
            }
        }

        public string ProgramFilesInstallDirectory
        {
            get
            {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    "NetGuardWatermark");
            }
        }
    }

    public sealed class CmdInstallerLauncher : IInstallerLauncher
    {
        public static ProcessStartInfo BuildStart(string installCmdPath, string arguments, string workingDirectory)
        {
            if (installCmdPath.IndexOf('"') >= 0) throw new ArgumentException("install path contains a quote");
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            psi.Arguments = "/d /c \"\"" + installCmdPath + "\" " + arguments + "\"";
            psi.WorkingDirectory = workingDirectory;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.EnvironmentVariables.Remove("NG_INSTALL_DEST");
            psi.EnvironmentVariables.Remove("NG_INSTALL_UI");
            psi.EnvironmentVariables.Remove("NG_INSTALL_ROOT");
            return psi;
        }

        public int Launch(string installCmdPath, string arguments, string workingDirectory)
        {
            ProcessStartInfo psi = BuildStart(installCmdPath, arguments, workingDirectory);
            using (Process child = Process.Start(psi))
            {
                child.WaitForExit();
                return child.ExitCode;
            }
        }
    }

    public sealed class InstallerOptions
    {
        public string Destination;
        public bool ProvisionWatch;
        public bool DowngradeWatch;

        public string InstallArguments
        {
            get
            {
                if (ProvisionWatch) return "/silent /provision-watch";
                if (DowngradeWatch) return "/silent /downgrade-watch";
                return "/silent";
            }
        }

        public static int TryParse(string[] args, out InstallerOptions options, out string error)
        {
            options = new InstallerOptions();
            error = null;
            bool silent = false;
            bool destination = false;
            if (args == null) args = new string[0];
            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Compare(arg, "/silent", StringComparison.OrdinalIgnoreCase) == 0)
                {
                    if (silent) return Usage("duplicate /silent", out error);
                    silent = true;
                    continue;
                }
                if (arg != null && arg.StartsWith("/dest:", StringComparison.OrdinalIgnoreCase))
                {
                    if (destination) return Usage("duplicate /dest", out error);
                    destination = true;
                    options.Destination = arg.Substring(6);
                    if (options.Destination.Length == 0) return 11;
                    continue;
                }
                if (string.Compare(arg, "/provision-watch", StringComparison.OrdinalIgnoreCase) == 0)
                {
                    if (options.ProvisionWatch) return Usage("duplicate /provision-watch", out error);
                    options.ProvisionWatch = true;
                    continue;
                }
                if (string.Compare(arg, "/downgrade-watch", StringComparison.OrdinalIgnoreCase) == 0)
                {
                    if (options.DowngradeWatch) return Usage("duplicate /downgrade-watch", out error);
                    options.DowngradeWatch = true;
                    continue;
                }
                return Usage("unsupported argument: " + arg, out error);
            }
            if (options.ProvisionWatch && options.DowngradeWatch)
                return Usage("watch provision and downgrade are mutually exclusive", out error);
            return 0;
        }

        private static int Usage(string message, out string error)
        {
            error = message;
            return 2;
        }
    }

    public static class InstallerPaths
    {
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDeviceW(string deviceName, IntPtr targetPath, int targetChars);

        // QueryDosDeviceW returns NUL-separated targets in one raw buffer; a
        // StringBuilder would silently truncate at the first embedded NUL.
        // Production always uses this size; the buffer-size argument is the
        // overflow fail-close seam (DestValidator's DriveBufferChars idiom).
        internal const int DriveBufferChars = 4096;
        private const string LocalVolumePrefix = "\\Device\\HarddiskVolume";

        public static bool IsUncPath(string path)
        {
            return path != null && (path.StartsWith("\\\\", StringComparison.Ordinal) ||
                path.StartsWith("//", StringComparison.Ordinal));
        }

        public static bool TryNormalizeDestination(string input, out string normalized, out string error)
        {
            normalized = null;
            error = null;
            if (input == null || input.Length < 3 || input != input.Trim())
            {
                error = "a local absolute destination is required";
                return false;
            }
            if (IsUncPath(input) || input[1] != ':' ||
                (input[2] != '\\' && input[2] != '/') ||
                !((input[0] >= 'A' && input[0] <= 'Z') || (input[0] >= 'a' && input[0] <= 'z')))
            {
                error = "UNC, device, relative and drive-relative destinations are rejected";
                return false;
            }
            const string forbidden = "\"'`&<>|%!^\r\n*?";
            if (input.IndexOfAny(forbidden.ToCharArray()) >= 0)
            {
                error = "destination contains a shell or wildcard character";
                return false;
            }
            string[] components = input.Replace('/', '\\').Split('\\');
            for (int i = 0; i < components.Length; i++)
            {
                string component = components[i];
                if (component == "." || component == ".." ||
                    component.TrimEnd(new char[] { ' ', '.' }) != component)
                {
                    error = "destination contains a traversal or trailing dot/space component";
                    return false;
                }
            }
            try
            {
                string full = Path.GetFullPath(input);
                string root = Path.GetPathRoot(full);
                if (!Path.IsPathRooted(full) || root == null ||
                    string.Compare(full.TrimEnd('\\'), root == null ? null : root.TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase) == 0)
                {
                    error = "a non-absolute drive root is not a valid install directory";
                    return false;
                }
                DriveInfo drive = new DriveInfo(root);
                if (drive.DriveType != DriveType.Fixed || IsSubstDrive(root.Substring(0, 2)))
                {
                    error = "the destination must be on a local fixed disk, not a mapped or SUBST drive";
                    return false;
                }
                if (OverlapsEvidenceRoot(full))
                {
                    error = "the destination overlaps an evidence Vault or Staging root";
                    return false;
                }
                if (HasReparsePoint(full, root, out error)) return false;
                normalized = full.TrimEnd('\\');
                return true;
            }
            catch (Exception ex)
            {
                error = "destination cannot be validated safely: " + ex.Message;
                normalized = null;
                return false;
            }
        }

        private static bool IsSubstDrive(string driveWithColon)
        {
            string[] targets = QueryVolumeTargets(driveWithColon, DriveBufferChars);
            for (int i = 0; i < targets.Length; i++)
                if (targets[i].StartsWith("\\??\\", StringComparison.Ordinal)) return true;
            return false;
        }

        // Read-only QueryDosDeviceW resolution. Any failure, including a
        // truncated target list that could hide a second volume identity,
        // fails closed as IOException (caller rejects the destination).
        internal static string[] QueryVolumeTargets(string driveWithColon, int bufferChars)
        {
            if (bufferChars < 1) bufferChars = 1;
            IntPtr buffer = Marshal.AllocHGlobal(bufferChars * 2);
            string targets;
            uint n;
            try
            {
                n = QueryDosDeviceW(driveWithColon, buffer, bufferChars);
                if (n == 0)
                    throw new IOException("cannot verify the drive volume identity (error " +
                        Marshal.GetLastWin32Error() + ")");
                if (n > (uint)bufferChars)
                    throw new IOException("cannot verify the drive volume identity (truncated target list)");
                targets = Marshal.PtrToStringUni(buffer, (int)n);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
            return targets.Split(new char[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
        }

        internal static List<string> VolumeIdentities(string driveWithColon, int bufferChars)
        {
            string[] targets = QueryVolumeTargets(driveWithColon, bufferChars);
            List<string> identities = new List<string>();
            bool substOrMapped = false;
            for (int i = 0; i < targets.Length; i++)
            {
                string entry = targets[i];
                if (entry.StartsWith("\\??\\", StringComparison.Ordinal)) substOrMapped = true;
                if (IsLocalHarddiskVolume(entry)) identities.Add(entry);
            }
            if (substOrMapped || identities.Count == 0)
                throw new IOException("cannot verify a local harddisk volume identity for " + driveWithColon);
            return identities;
        }

        private static bool IsLocalHarddiskVolume(string target)
        {
            if (target.Length <= LocalVolumePrefix.Length ||
                !target.StartsWith(LocalVolumePrefix, StringComparison.Ordinal)) return false;
            string digits = target.Substring(LocalVolumePrefix.Length);
            for (int i = 0; i < digits.Length; i++)
                if (digits[i] < '0' || digits[i] > '9') return false;
            return true;
        }

        private static List<string> VolumeIdentitiesForPath(string path, int bufferChars)
        {
            string full = Path.GetFullPath(path);
            string root = Path.GetPathRoot(full);
            if (IsUncPath(full) || root == null || root.Length != 3 || root[1] != ':')
                throw new IOException("cannot verify the volume identity of a non-local path");
            return VolumeIdentities(root.Substring(0, 2), bufferChars);
        }

        private static bool HasReparsePoint(string full, string root, out string error)
        {
            error = null;
            string current = root;
            string remainder = full.Substring(root.Length);
            string[] parts = remainder.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                current = Path.Combine(current, parts[i]);
                FileAttributes attributes;
                try { attributes = File.GetAttributes(current); }
                catch (FileNotFoundException) { break; }
                catch (DirectoryNotFoundException) { break; }
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    error = "junctions, symlinks and other reparse points are rejected: " + current;
                    return true;
                }
            }
            return false;
        }

        private static bool OverlapsEvidenceRoot(string destination)
        {
            string allUsers = Environment.GetEnvironmentVariable("ALLUSERSPROFILE");
            if (allUsers == null || allUsers.Length == 0)
                allUsers = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string local = Environment.GetEnvironmentVariable("LOCALAPPDATA");
            if (local == null || local.Length == 0)
                local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (allUsers != null && allUsers.Length > 0 &&
                PathsOverlap(destination, Path.Combine(allUsers, "NetGuard\\Vault"))) return true;
            if (local != null && local.Length > 0 &&
                PathsOverlap(destination, Path.Combine(local, "NetGuard\\Evidence\\Staging"))) return true;
            return false;
        }

        private static bool PathsOverlap(string left, string right)
        {
            return PathsOverlap(left, right,
                VolumeIdentitiesForPath(left, DriveBufferChars),
                VolumeIdentitiesForPath(right, DriveBufferChars));
        }

        // Overlap by VOLUME IDENTITY, not drive-letter text. Production resolves
        // both lists with QueryDosDeviceW; the injected-list overload is a test
        // seam proving that a second drive letter on the same
        // \Device\HarddiskVolumeN cannot hide an at/inside/above overlap of the
        // wrapper's own Vault/Staging roots. Only the canonicalized tails below
        // the drive prefix are compared once the volume identities intersect.
        internal static bool PathsOverlap(string left, string right,
            List<string> leftVolumes, List<string> rightVolumes)
        {
            if (leftVolumes == null || rightVolumes == null)
                throw new IOException("volume identities are unavailable");
            if (!VolumesIntersect(leftVolumes, rightVolumes)) return false;
            string a = TailAfterDrive(Path.GetFullPath(left).TrimEnd('\\'));
            string b = TailAfterDrive(Path.GetFullPath(right).TrimEnd('\\'));
            if (a.Length == 0 || b.Length == 0) return true;
            if (string.Compare(a, b, StringComparison.OrdinalIgnoreCase) == 0) return true;
            return StartsWithSegment(a, b) || StartsWithSegment(b, a);
        }

        private static bool VolumesIntersect(List<string> a, List<string> b)
        {
            for (int i = 0; i < a.Count; i++)
                for (int j = 0; j < b.Count; j++)
                    if (string.Compare(a[i], b[j], StringComparison.OrdinalIgnoreCase) == 0) return true;
            return false;
        }

        private static string TailAfterDrive(string normalizedPath)
        {
            if (normalizedPath == null || normalizedPath.Length <= 3) return "";
            return normalizedPath.Substring(3);
        }

        private static bool StartsWithSegment(string s, string prefix)
        {
            if (prefix.Length == 0 || s.Length <= prefix.Length) return false;
            if (string.Compare(s, 0, prefix, 0, prefix.Length, StringComparison.OrdinalIgnoreCase) != 0)
                return false;
            return s[prefix.Length] == '\\' || prefix[prefix.Length - 1] == '\\';
        }
    }

    public sealed class PayloadException : Exception
    {
        public PayloadException(string message) : base(message) { }
        public PayloadException(string message, Exception inner) : base(message, inner) { }
    }

    public static class PayloadManifest
    {
        public static Dictionary<string, string> Read(Stream stream)
        {
            if (stream == null) throw new PayloadException("payload manifest stream is missing");
            string text;
            try
            {
                using (StreamReader reader = new StreamReader(stream, new UTF8Encoding(false, true), true))
                    text = reader.ReadToEnd();
            }
            catch (Exception ex)
            {
                throw new PayloadException("payload manifest is not valid UTF-8", ex);
            }
            string[] lines = text.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
            Dictionary<string, string> entries = new Dictionary<string, string>(StringComparer.Ordinal);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i];
                if (line.EndsWith("\r", StringComparison.Ordinal)) line = line.Substring(0, line.Length - 1);
                if (line.Length < 68 || line[64] != ' ' || line[65] != ' ')
                    throw new PayloadException("malformed payload manifest line " + (i + 1));
                string hash = line.Substring(0, 64);
                string path = line.Substring(66);
                if (!IsSha256(hash) || !PayloadLayout.IsExpectedPath(path) || entries.ContainsKey(path))
                    throw new PayloadException("unexpected, duplicate or invalid payload manifest line " + (i + 1));
                entries.Add(path, hash.ToLowerInvariant());
            }
            if (entries.Count != PayloadLayout.ExpectedPaths.Length)
                throw new PayloadException("payload manifest does not contain exactly the eleven delivery files");
            for (int i = 0; i < PayloadLayout.ExpectedPaths.Length; i++)
                if (!entries.ContainsKey(PayloadLayout.ExpectedPaths[i]))
                    throw new PayloadException("payload manifest is missing " + PayloadLayout.ExpectedPaths[i]);
            return entries;
        }

        private static bool IsSha256(string hash)
        {
            if (hash.Length != 64) return false;
            for (int i = 0; i < hash.Length; i++)
            {
                char c = hash[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
            }
            return true;
        }
    }

    internal static class PayloadHash
    {
        public static string File(string path)
        {
            using (FileStream stream = System.IO.File.OpenRead(path)) return Stream(stream);
        }

        public static string Stream(Stream stream)
        {
            using (SHA256Managed sha = new SHA256Managed()) return Hex(sha.ComputeHash(stream));
        }

        public static string Hex(byte[] hash)
        {
            StringBuilder text = new StringBuilder(hash.Length * 2);
            for (int i = 0; i < hash.Length; i++) text.Append(hash[i].ToString("x2"));
            return text.ToString();
        }
    }

    internal sealed class CommitRecord
    {
        public string Target;
        public string Backup;
        public bool WasExisting;
    }

    public static class PayloadExtractor
    {
        public static void Extract(IPayloadResourceSource resources, string destination,
            Dictionary<string, string> manifest)
        {
            string stage = Path.Combine(destination, ".ng-singlefile-" + Guid.NewGuid().ToString("N"));
            string stagePayload = Path.Combine(stage, "payload");
            string backupRoot = Path.Combine(stage, "backup");
            List<CommitRecord> committed = new List<CommitRecord>();
            Directory.CreateDirectory(destination);
            Directory.CreateDirectory(stagePayload);
            try
            {
                for (int i = 0; i < PayloadLayout.ExpectedPaths.Length; i++)
                {
                    string relative = PayloadLayout.ExpectedPaths[i];
                    string staged = DiskPath(stagePayload, relative);
                    Directory.CreateDirectory(Path.GetDirectoryName(staged));
                    CopyResource(resources, PayloadLayout.ResourceName(relative), staged, manifest[relative],
                        relative.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
                }

                for (int i = 0; i < PayloadLayout.ExpectedPaths.Length; i++)
                {
                    string relative = PayloadLayout.ExpectedPaths[i];
                    string staged = DiskPath(stagePayload, relative);
                    string target = DiskPath(destination, relative);
                    Directory.CreateDirectory(Path.GetDirectoryName(target));
                    CommitRecord record = new CommitRecord();
                    record.Target = target;
                    record.WasExisting = File.Exists(target);
                    if (record.WasExisting)
                    {
                        record.Backup = DiskPath(backupRoot, relative);
                        Directory.CreateDirectory(Path.GetDirectoryName(record.Backup));
                        File.Replace(staged, target, record.Backup, true);
                    }
                    else
                    {
                        File.Move(staged, target);
                    }
                    committed.Add(record);
                    if (PayloadHash.File(target) != manifest[relative])
                        throw new PayloadException("committed payload hash mismatch: " + relative);
                }
                DeleteDirectory(stage);
            }
            catch
            {
                Rollback(committed);
                DeleteDirectory(stage);
                throw;
            }
        }

        private static void CopyResource(IPayloadResourceSource resources, string resourceName,
            string staged, string expectedHash, bool executable)
        {
            Stream input;
            try
            {
                input = resources.Open(resourceName);
                if (input == null) throw new PayloadException("resource returned a null stream: " + resourceName);
            }
            catch (Exception ex)
            {
                if (ex is PayloadException) throw;
                throw new PayloadException("cannot read embedded payload resource " + resourceName, ex);
            }
            using (input)
            using (SHA256Managed sha = new SHA256Managed())
            using (FileStream output = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                byte[] buffer = new byte[32768];
                int read;
                long total = 0;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    sha.TransformBlock(buffer, 0, read, null, 0);
                    output.Write(buffer, 0, read);
                    total += read;
                }
                sha.TransformFinalBlock(buffer, 0, 0);
                output.Flush();
                if (PayloadHash.Hex(sha.Hash) != expectedHash)
                    throw new PayloadException("embedded payload hash mismatch: " + resourceName);
                if (executable && total <= 4096)
                    throw new PayloadException("embedded executable is not larger than 4096 bytes: " + resourceName);
            }
        }

        private static string DiskPath(string root, string relative)
        {
            return Path.Combine(root, relative.Replace('/', '\\'));
        }

        private static void Rollback(List<CommitRecord> committed)
        {
            for (int i = committed.Count - 1; i >= 0; i--)
            {
                CommitRecord record = committed[i];
                try
                {
                    if (record.WasExisting)
                    {
                        if (File.Exists(record.Target)) File.Replace(record.Backup, record.Target, null, true);
                        else File.Move(record.Backup, record.Target);
                    }
                    else if (File.Exists(record.Target))
                    {
                        File.Delete(record.Target);
                    }
                }
                catch
                {
                    // Keep rolling back the other files. The original failure is
                    // still returned and no install process is launched.
                }
            }
        }

        private static void DeleteDirectory(string path)
        {
            try { if (Directory.Exists(path)) Directory.Delete(path, true); }
            catch { }
        }
    }

    public sealed class InstallLogTail
    {
        private readonly string path;
        private long offset;
        private bool usable;

        private InstallLogTail(string path)
        {
            this.path = path;
            try
            {
                offset = File.Exists(path) ? new FileInfo(path).Length : 0;
                usable = true;
            }
            catch { usable = false; }
        }

        public static InstallLogTail Begin(string path)
        {
            return new InstallLogTail(path);
        }

        public string ReadAppended()
        {
            if (!usable) return null;
            try
            {
                using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete))
                {
                    if (stream.Length < offset) return null;
                    stream.Seek(offset, SeekOrigin.Begin);
                    using (StreamReader reader = new StreamReader(stream, Encoding.Default, true))
                    {
                        string text = reader.ReadToEnd();
                        offset = stream.Position;
                        return text;
                    }
                }
            }
            catch { return null; }
        }
    }

    public static class InstallSuccessGate
    {
        private static bool IsPhasePre(string line)
        {
            return line.StartsWith("phase=pre ", StringComparison.Ordinal) || line == "phase=pre";
        }

        // A watch-mode run of install.cmd jumps to :WATCH_PROVISION /
        // :WATCH_DOWNGRADE before the body that emits SUCCESS, so a fresh
        // phase=pre is the only honest evidence that this child ran at all.
        public static bool HasFreshPre(string appendedText)
        {
            if (appendedText == null) return false;
            string[] lines = appendedText.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < lines.Length; i++)
                if (IsPhasePre(lines[i].Trim())) return true;
            return false;
        }

        public static bool HasFreshSuccess(string appendedText)
        {
            if (appendedText == null) return false;
            string[] lines = appendedText.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
            bool freshPre = false;
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (IsPhasePre(line))
                {
                    freshPre = true;
                    continue;
                }
                if (freshPre && line == "[RESULT] SUCCESS rc=0") return true;
            }
            return false;
        }
    }

    internal sealed class InstallerLog
    {
        private readonly string path;

        public InstallerLog(string tempPath)
        {
            path = Path.Combine(tempPath, "NetGuardClientSetup.log");
        }

        public void Write(string message)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                File.AppendAllText(path, DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") + " " + message + "\r\n",
                    new UTF8Encoding(false));
            }
            catch
            {
                // Logging must never turn an otherwise valid install into a
                // different exit code. install.cmd retains its own audited log.
            }
        }
    }

    public sealed class InstallerRunner
    {
        private readonly IPayloadResourceSource resources;
        private readonly IInstallerIdentity identity;
        private readonly IInstallerEnvironment environment;
        private readonly IInstallerLauncher launcher;

        public InstallerRunner(IPayloadResourceSource resources, IInstallerIdentity identity,
            IInstallerEnvironment environment, IInstallerLauncher launcher)
        {
            if (resources == null) throw new ArgumentNullException("resources");
            if (identity == null) throw new ArgumentNullException("identity");
            if (environment == null) throw new ArgumentNullException("environment");
            if (launcher == null) throw new ArgumentNullException("launcher");
            this.resources = resources;
            this.identity = identity;
            this.environment = environment;
            this.launcher = launcher;
        }

        public int Run(string[] args)
        {
            string tempPath;
            try { tempPath = environment.TempPath; }
            catch (Exception ex)
            {
                int environmentCode = SystemInstallerEnvironment.TempPathUnusableExitCode;
                Console.Error.WriteLine("NetGuardClientSetup: phase=environment error=" + ex.Message +
                    " (exit " + environmentCode + ")");
                return environmentCode;
            }
            InstallerLog log = new InstallerLog(tempPath);
            log.Write("phase=start");
            InstallerOptions options;
            string error;
            int parse = InstallerOptions.TryParse(args, out options, out error);
            if (parse != 0) return Finish(log, parse, "phase=arguments error=" + error);
            bool isAdmin;
            try { isAdmin = identity.IsAdministratorOrSystem(); }
            catch (Exception ex) { return Finish(log, 10, "phase=identity error=" + ex.Message); }
            if (!isAdmin) return Finish(log, 10, "phase=identity result=admin-required");

            string requested = options.Destination ?? environment.ProgramFilesInstallDirectory;
            string destination;
            if (!InstallerPaths.TryNormalizeDestination(requested, out destination, out error))
                return Finish(log, 11, "phase=destination error=" + error);

            Dictionary<string, string> manifest;
            try
            {
                PayloadLayout.ValidateResourceNames(resources.GetResourceNames());
                using (Stream stream = resources.Open(PayloadLayout.ManifestResourceName))
                    manifest = PayloadManifest.Read(stream);
            }
            catch (Exception ex)
            {
                return Finish(log, 20, "phase=manifest error=" + ex.Message);
            }

            try
            {
                log.Write("phase=extract destination=" + destination);
                PayloadExtractor.Extract(resources, destination, manifest);
            }
            catch (PayloadException ex)
            {
                return Finish(log, 20, "phase=verify error=" + ex.Message);
            }
            catch (Exception ex)
            {
                return Finish(log, 21, "phase=extract error=" + ex.Message);
            }

            int exitCode;
            InstallLogTail successTail = InstallLogTail.Begin(Path.Combine(tempPath, "NetGuard_install.log"));
            try
            {
                log.Write("phase=launch arguments=" + options.InstallArguments);
                exitCode = launcher.Launch(Path.Combine(destination, "install.cmd"),
                    options.InstallArguments, destination);
            }
            catch (Exception ex)
            {
                return Finish(log, 22, "phase=launch error=" + ex.Message);
            }
            if (exitCode == 0)
            {
                string appended = successTail.ReadAppended();
                bool watchOperation = options.ProvisionWatch || options.DowngradeWatch;
                if (watchOperation)
                {
                    // install.cmd's watch branches jump before the body call
                    // that emits [RESULT] SUCCESS rc=0; they still log a fresh
                    // phase=pre. Require that tail, never claim install success.
                    if (!InstallSuccessGate.HasFreshPre(appended))
                        return Finish(log, 23, "phase=success-gate error=no-fresh-phase-pre-on-watch-run");
                    log.Write("phase=success-gate status=watch operation, not an install success");
                    Console.WriteLine("NetGuardClientSetup: watch operation, not an install success");
                }
                else
                {
                    if (!InstallSuccessGate.HasFreshSuccess(appended))
                        return Finish(log, 23, "phase=success-gate error=no-fresh-phase-pre-and-success");
                    log.Write("phase=success-gate result=fresh-success");
                }
            }
            log.Write("phase=exit code=" + exitCode);
            Console.WriteLine("NetGuardClientSetup: install.cmd exit code " + exitCode);
            return exitCode;
        }

        private static int Finish(InstallerLog log, int code, string message)
        {
            log.Write(message);
            log.Write("phase=exit code=" + code);
            if (code == 0) Console.WriteLine(message);
            else Console.Error.WriteLine("NetGuardClientSetup: " + message + " (exit " + code + ")");
            return code;
        }
    }

    public static class InstallerMain
    {
        public static int Main(string[] args)
        {
            string location = Assembly.GetExecutingAssembly().Location;
            if (InstallerPaths.IsUncPath(location))
            {
                Console.Error.WriteLine("NetGuardClientSetup: copy the exe to a local fixed disk before running (exit 11)");
                return 11;
            }
            InstallerRunner runner = new InstallerRunner(
                new AssemblyPayloadResources(Assembly.GetExecutingAssembly()),
                new WindowsInstallerIdentity(), new SystemInstallerEnvironment(), new CmdInstallerLauncher());
            return runner.Run(args);
        }
    }
}
