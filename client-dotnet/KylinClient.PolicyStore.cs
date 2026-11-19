using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace NetGuard.Kylin
{
    /// <summary>The only OS permission operation required by the policy store.</summary>
    public interface IPosixPermissions
    {
        void SetMode(string path, int mode);
    }

    /// <summary>
    /// Rejects writing credentials through a symbolic-link destination. Reading
    /// link state uses no elevation; unexpected read failures propagate so an
    /// unreadable destination is never treated as safe. Windows tests inject a
    /// fake because creating real symlinks there needs privileges.
    /// </summary>
    public interface IDestinationLinkGuard
    {
        bool IsSymbolicLink(string path);
    }

    /// <summary>Production guard. lstat-style link detection, no target resolution.</summary>
    public sealed class NativeDestinationLinkGuard : IDestinationLinkGuard
    {
        public bool IsSymbolicLink(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                if (new FileInfo(path).LinkTarget != null) return true;
                return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
            }
            // A missing destination is the normal first-write case. Every other
            // I/O or access failure fails closed instead of becoming "not a link".
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
        }
    }

    /// <summary>Linux production adapter. Windows tests must supply a fake instead.</summary>
    public sealed class NativePosixPermissions : IPosixPermissions
    {
        public void SetMode(string path, int mode)
        {
            if (!OperatingSystem.IsLinux())
                throw new PlatformNotSupportedException("POSIX chmod is available only on Linux");
            if (mode < 0) throw new ArgumentOutOfRangeException("mode");
            if (Chmod(path, unchecked((uint)mode)) != 0)
                throw new IOException("chmod failed with errno " + Marshal.GetLastWin32Error());
        }

        [DllImport("libc", EntryPoint = "chmod", SetLastError = true)]
        private static extern int Chmod(string path, uint mode);
    }

    /// <summary>
    /// Machine-root policy/credential storage with a separate per-user staging root.
    /// Construction performs no filesystem access; tests override NG_INSTALL_ROOT/HOME.
    /// </summary>
    public sealed class KylinPolicyStore
    {
        public const int CredentialMode = 0x180; // 0600
        public const string SafeBaseline =
            "policy_id=pol-local-safe-baseline\n" +
            "policy_rev=0\n" +
            "policy_hash=\n" +
            "watch_state=safe-baseline\n";

        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private static readonly ConcurrentDictionary<string, object> ProcessLocks =
            new ConcurrentDictionary<string, object>();
        private readonly IPosixPermissions _permissions;
        private readonly IDestinationLinkGuard _linkGuard;

        public KylinPolicyStore(IPosixPermissions permissions, string userDataRoot = null,
            IDestinationLinkGuard linkGuard = null)
        {
            _permissions = permissions ?? new NativePosixPermissions();
            _linkGuard = linkGuard ?? new NativeDestinationLinkGuard();
            string installRoot = Environment.GetEnvironmentVariable("NG_INSTALL_ROOT");
            if (string.IsNullOrWhiteSpace(installRoot)) installRoot = Path.DirectorySeparatorChar.ToString();
            string fullInstallRoot = Path.GetFullPath(installRoot);
            MachineConfigRoot = Path.Combine(fullInstallRoot, "etc", "netguard");
            MachineDataRoot = Path.Combine(fullInstallRoot, "var", "lib", "netguard");
            string homeRoot = ResolveHomeRoot();
            UserDataRoot = ResolveUserDataRoot(userDataRoot, homeRoot);
            UserStagingRoot = Path.Combine(UserDataRoot, "staging");

            RejectSystemProfile(MachineConfigRoot);
            RejectSystemProfile(MachineDataRoot);
            RejectSystemProfile(UserDataRoot);
            if (PathsOverlap(UserDataRoot, MachineConfigRoot) || PathsOverlap(UserDataRoot, MachineDataRoot))
                throw new InvalidOperationException("user and machine data roots must be separate");
            if (homeRoot != null && (PathsOverlap(MachineConfigRoot, homeRoot) || PathsOverlap(MachineDataRoot, homeRoot)))
                throw new InvalidOperationException("machine data roots must not overlap the resolved HOME");

            PolicyPath = Path.Combine(MachineDataRoot, "policy.cache");
            CredentialPath = Path.Combine(MachineConfigRoot, "device.credential");
            LockPath = Path.Combine(MachineDataRoot, "policy.lock");
        }

        public string MachineConfigRoot { get; private set; }
        public string MachineDataRoot { get; private set; }
        public string UserDataRoot { get; private set; }
        public string UserStagingRoot { get; private set; }
        public string PolicyPath { get; private set; }
        public string CredentialPath { get; private set; }
        public string LockPath { get; private set; }

        public bool HasProvisionedCredential
        {
            get
            {
                try
                {
                    FileInfo credential = new FileInfo(CredentialPath);
                    return credential.Exists && credential.Length > 0;
                }
                catch (IOException) { return false; }
                catch (UnauthorizedAccessException) { return false; }
            }
        }

        /// <summary>
        /// The provisioning gate only. Display and identity gates are independent;
        /// an absent/empty credential can never enter Watch or manufacture a v1 identity.
        /// </summary>
        public bool CanEnterWatch { get { return HasProvisionedCredential; } }

        public string LoadPolicy()
        {
            if (!HasProvisionedCredential) return SafeBaseline;
            try { return File.ReadAllText(PolicyPath, Utf8); }
            catch (FileNotFoundException) { return SafeBaseline; }
            catch (DirectoryNotFoundException) { return SafeBaseline; }
            catch (DecoderFallbackException) { return SafeBaseline; }
        }

        public void SavePolicy(string policyText)
        {
            if (policyText == null) throw new ArgumentNullException("policyText");
            AtomicWrite(PolicyPath, Utf8.GetBytes(policyText), false);
        }

        public void SaveCredential(byte[] credential)
        {
            if (credential == null) throw new ArgumentNullException("credential");
            if (credential.Length == 0) throw new ArgumentException("credential cannot be empty", "credential");
            AtomicWrite(CredentialPath, credential, true);
        }

        /// <summary>
        /// Writes only the effective public policy into a new/empty directory. The
        /// credential and user staging trees are never enumerated or copied.
        /// </summary>
        public void ExportPublicPackage(string destinationDirectory)
        {
            if (string.IsNullOrWhiteSpace(destinationDirectory))
                throw new ArgumentException("destinationDirectory is required", "destinationDirectory");
            string fullDestination = Path.GetFullPath(destinationDirectory);
            if (Directory.Exists(fullDestination) && Directory.GetFileSystemEntries(fullDestination).Length != 0)
                throw new InvalidOperationException("public package destination must be empty");
            Directory.CreateDirectory(fullDestination);
            string destination = Path.Combine(fullDestination, "policy.cache");
            string temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
            byte[] bytes = Utf8.GetBytes(LoadPolicy());
            try
            {
                using (FileStream stream = new FileStream(
                    temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    stream.Write(bytes, 0, bytes.Length);
                    stream.Flush(true);
                }
                File.Move(temporary, destination, true);
            }
            catch
            {
                try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
                throw;
            }
        }

        private void AtomicWrite(string destination, byte[] bytes, bool credential)
        {
            if (OperatingSystem.IsMacOS())
                throw new PlatformNotSupportedException("Kylin policy file locking supports Linux and Windows tests only");
            // Credential destinations must be refused before any chmod or replace:
            // chmod follows symlinks and File.Move/FileStream creation through a
            // dangling link would write the secret bytes at the attacker-chosen
            // target. Policy destinations are public and stay ungated.
            if (credential && _linkGuard.IsSymbolicLink(destination))
                throw new InvalidOperationException(
                    "the credential destination must not be a symbolic link");
            string directory = Path.GetDirectoryName(destination);
            object processLock = ProcessLocks.GetOrAdd(Path.GetFullPath(LockPath), _ => new object());
            lock (processLock)
            {
                Directory.CreateDirectory(MachineDataRoot);
                Directory.CreateDirectory(directory);
                using (FileStream lockStream = new FileStream(
                    LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.WriteThrough))
                {
                    lockStream.Lock(0, 1);
                    bool emptyCredentialPlaceholder = false;
                    string temporary = Path.Combine(directory,
                        Path.GetFileName(destination) + "." + Guid.NewGuid().ToString("N") + ".tmp");
                    try
                    {
                        if (credential)
                        {
                            // Tighten an existing destination, or create an empty 0600
                            // placeholder before any secret bytes are written. A failed
                            // replacement therefore leaves the previous credential intact.
                            if (!File.Exists(destination))
                            {
                                using (FileStream placeholder = new FileStream(
                                    destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.WriteThrough))
                                { }
                                emptyCredentialPlaceholder = true;
                            }
                            _permissions.SetMode(destination, CredentialMode);
                        }

                        using (FileStream stream = new FileStream(
                            temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                        {
                            if (credential) _permissions.SetMode(temporary, CredentialMode);
                            stream.Write(bytes, 0, bytes.Length);
                            stream.Flush(true);
                        }
                        // Same-directory rename/replace is the atomic publication point.
                        File.Move(temporary, destination, true);
                        emptyCredentialPlaceholder = false;
                    }
                    catch
                    {
                        try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
                        if (emptyCredentialPlaceholder)
                        {
                            try
                            {
                                if (File.Exists(destination) && new FileInfo(destination).Length == 0)
                                    File.Delete(destination);
                            }
                            catch { }
                        }
                        throw;
                    }
                }
            }
        }

        private static string ResolveHomeRoot()
        {
            string home = Environment.GetEnvironmentVariable("HOME");
            if (string.IsNullOrWhiteSpace(home)) home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return string.IsNullOrWhiteSpace(home) ? null : Path.GetFullPath(home);
        }

        private static string ResolveUserDataRoot(string explicitRoot, string homeRoot)
        {
            if (!string.IsNullOrWhiteSpace(explicitRoot)) return Path.GetFullPath(explicitRoot);
            if (string.IsNullOrWhiteSpace(homeRoot))
                throw new InvalidOperationException("a per-user HOME is required");
            return Path.Combine(homeRoot, ".local", "share", "netguard");
        }

        private static void RejectSystemProfile(string path)
        {
            if (path.IndexOf("systemprofile", StringComparison.OrdinalIgnoreCase) >= 0)
                throw new InvalidOperationException("systemprofile is not a Kylin user data root");
        }

        private static bool PathsOverlap(string left, string right)
        {
            string a = Path.GetFullPath(left).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string b = Path.GetFullPath(right).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            StringComparison comparison = OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            return a.Equals(b, comparison)
                || a.StartsWith(b + Path.DirectorySeparatorChar, comparison)
                || b.StartsWith(a + Path.DirectorySeparatorChar, comparison);
        }
    }
}
