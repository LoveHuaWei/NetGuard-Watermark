// ============================================================================
// NetGuard visual installer - setup wizard entry and the shared install
// destination validator (visual installer Task 1).
//
// Spec: docs/superpowers/specs/2026-11-20-visual-installer-validation-design.md
//
// One shared C# validator core serves the GUI precheck, the install.cmd
// batch entry and the tests. There is no second batch string-comparison
// implementation: install.cmd collects the destination and calls
//
//     NetGuardSetup --validate-dest
//
// with the destination in NG_INSTALL_DEST and the evidence roots in NG_VAULT
// (machine Vault) and NG_STAG (per-user Staging). Inputs are passed through
// environment variables, never spliced into a shell command line.
//
// Exit codes: 0 = valid, 11 = rejected, 12 = cannot safely validate.
//
// Validation rules (spec section 2, all fail-closed):
//   - only local drive-letter absolute directories; relative, UNC, root,
//     device, empty, whitespace and newline inputs are rejected;
//   - spaces, parentheses and non-ASCII (Chinese) names are preserved and
//     accepted; the documented conservative metacharacters
//     " ' ` & < > | % ! ^  are rejected;
//   - ".." traversal, "." components, component-final "." or " ", doubled
//     separators and 8.3 short-name alias input (~ followed by a digit) are
//     rejected textually so a normalized alias cannot slip through;
//   - Path.GetFullPath canonicalizes, GetLongPathName expands the resolvable
//     existing prefix (short names are an alias oracle only, never the
//     install directory), and the destination is compared with both evidence
//     roots for equality, containment and ancestry;
//   - every existing component of the destination and of both evidence roots
//     is checked for FileAttributes.ReparsePoint (junction, symlink, cloud
//     placeholder); a nonexistent tail falls back to the nearest existing
//     ancestor;
//   - QueryDosDevice identifies SUBST/mapped drive letters and non-local
//     volumes for the destination, Vault and Staging drives - no subst/fsutil/
//     findstr executable and no PATH dependency;
//   - any normalization or read failure fails closed (12), never accepted.
//
// .NET 3.5 / C# 3 only: no async/await, no Task, no LINQ. The GUI itself is
// implemented by a later task; this file provides the shared core and the
// --validate-dest entry.
// ============================================================================

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace NetGuard.Setup
{
    /// <summary>
    /// kernel32 interop used by the validator (Unicode entry points, explicit
    /// last-error capture so failures can fail closed deterministically).
    /// </summary>
    internal static class UnsafeNative
    {
        public const uint InvalidFileAttributes = 0xFFFFFFFF;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);

        // QueryDosDevice returns NUL-separated targets in one buffer, so it
        // is marshaled through a raw buffer (a StringBuilder would silently
        // truncate at the first embedded NUL).
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint QueryDosDeviceW(string lpDeviceName, IntPtr lpTargetPath, int ucchMax);
    }

    /// <summary>
    /// The one shared install-destination validator. Validate returns
    /// Valid (0), Rejected (11) or Unsafe (12) and fills <paramref name="error"/>
    /// with an ASCII reason for any non-zero result.
    /// </summary>
    public static class DestValidator
    {
        public const int Valid = 0;
        public const int Rejected = 11;
        public const int Unsafe = 12;

        private const string LocalVolumePrefix = "\\Device\\HarddiskVolume";

        // Conservative product restriction documented in the spec: these
        // cmd/PowerShell metacharacters never appear in an accepted
        // destination or evidence root. Direct /dest "^" loss documented for
        // the batch channel cannot be detected there; the GUI/env channel
        // rejects it here.
        private static readonly char[] MetaChars = new char[]
        {
            '"', '\'', '`', '&', '<', '>', '|', '%', '!', '^'
        };

        public static int Validate(string destination, string vault, string staging, out string error)
        {
            error = null;
            // any unexpected exception anywhere below fails closed: the
            // destination is never accepted because a check could not run
            try
            {
                return ValidateCore(destination, vault, staging, out error);
            }
            catch (Exception ex)
            {
                error = "validation failed closed: " + ex.GetType().Name;
                return Unsafe;
            }
        }

        private static int ValidateCore(string destination, string vault, string staging, out string error)
        {
            error = null;
            if (destination == null || destination.Length == 0)
            {
                error = "destination is empty";
                return Rejected;
            }
            if (vault == null || vault.Length == 0)
            {
                error = "vault path is empty";
                return Rejected;
            }
            if (staging == null || staging.Length == 0)
            {
                error = "staging path is empty";
                return Rejected;
            }

            // textual shape rules first - they reject before any filesystem
            // access, so a forged value never reaches a probe
            int rc = CheckText(destination, "destination", out error);
            if (rc != 0) return rc;
            rc = CheckText(vault, "vault", out error);
            if (rc != 0) return rc;
            rc = CheckText(staging, "staging", out error);
            if (rc != 0) return rc;

            // canonicalization - Path.GetFullPath strips trailing dots and
            // spaces from components (a silent alias), which is exactly why
            // those forms are rejected textually above
            string fullDestination;
            string fullVault;
            string fullStaging;
            rc = Canonicalize(destination, "destination", out fullDestination, out error);
            if (rc != 0) return rc;
            rc = Canonicalize(vault, "vault", out fullVault, out error);
            if (rc != 0) return rc;
            rc = Canonicalize(staging, "staging", out fullStaging, out error);
            if (rc != 0) return rc;

            // drive check: local volume only, no SUBST/mapped alias, for all
            // three paths (spec: destination, Vault and Staging drives)
            rc = CheckDrive(fullDestination, "destination", out error);
            if (rc != 0) return rc;
            rc = CheckDrive(fullVault, "vault", out error);
            if (rc != 0) return rc;
            rc = CheckDrive(fullStaging, "staging", out error);
            if (rc != 0) return rc;

            // component walk: reparse points on every existing component of
            // the destination and of both evidence roots, nonexistent tails
            // fall back to the nearest existing ancestor; GetLongPathName
            // expands the existing prefix so comparisons use long names
            string normDestination;
            string normVault;
            string normStaging;
            rc = WalkAndNormalize(fullDestination, "destination", out normDestination, out error);
            if (rc != 0) return rc;
            rc = WalkAndNormalize(fullVault, "vault", out normVault, out error);
            if (rc != 0) return rc;
            rc = WalkAndNormalize(fullStaging, "staging", out normStaging, out error);
            if (rc != 0) return rc;

            // the install destination must not be at, inside or above either
            // evidence root
            rc = CheckOverlap(normDestination, normVault, "destination", "vault", out error);
            if (rc != 0) return rc;
            rc = CheckOverlap(normDestination, normStaging, "destination", "staging", out error);
            if (rc != 0) return rc;

            return Valid;
        }

        /// <summary>
        /// Textual shape rules, applied before any filesystem access. Only a
        /// "X:\component" local absolute directory passes; every rejection
        /// here is deterministic and needs no probing.
        /// </summary>
        private static int CheckText(string value, string label, out string error)
        {
            error = null;
            if (value.Length < 3)
            {
                error = label + ": too short for a local drive-absolute directory";
                return Rejected;
            }
            char drive = value[0];
            if (!((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')))
            {
                error = label + ": not a local drive-letter absolute directory (relative/UNC/device paths are rejected)";
                return Rejected;
            }
            if (value[1] != ':')
            {
                error = label + ": not a local drive-letter absolute directory";
                return Rejected;
            }
            if (value[2] != '\\')
            {
                error = label + ": the drive must be followed by a backslash (drive-relative paths are rejected)";
                return Rejected;
            }

            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c < 32)
                {
                    error = label + ": control characters and newlines are rejected";
                    return Rejected;
                }
                for (int m = 0; m < MetaChars.Length; m++)
                {
                    if (c == MetaChars[m])
                    {
                        error = label + ": shell/PowerShell metacharacters are rejected";
                        return Rejected;
                    }
                }
                if (c == '~' && i + 1 < value.Length && value[i + 1] >= '0' && value[i + 1] <= '9')
                {
                    error = label + ": 8.3 short-name alias input is rejected";
                    return Rejected;
                }
            }

            // a single trailing separator is normalized away (matches the
            // batch behavior); doubled separators are rejected below
            int end = value.Length;
            while (end > 3 && (value[end - 1] == '\\' || value[end - 1] == '/')) end--;
            if (end == 3)
            {
                error = label + ": the drive root itself is not a valid install directory";
                return Rejected;
            }

            // component analysis on [3, end): split on both separators
            int start = 3;
            for (int i = 3; i <= end; i++)
            {
                if (i == end || value[i] == '\\' || value[i] == '/')
                {
                    int len = i - start;
                    if (len == 0)
                    {
                        error = label + ": empty path component (doubled separators are rejected)";
                        return Rejected;
                    }
                    char last = value[i - 1];
                    if (last == '.' || last == ' ')
                    {
                        error = label + ": component-final '.' or ' ' is rejected (Win32 would strip it into a different directory)";
                        return Rejected;
                    }
                    if (len == 1 && value[start] == '.')
                    {
                        error = label + ": '.' components are rejected";
                        return Rejected;
                    }
                    if (len == 2 && value[start] == '.' && value[start + 1] == '.')
                    {
                        error = label + ": '..' traversal components are rejected";
                        return Rejected;
                    }
                    start = i + 1;
                }
            }
            return Valid;
        }

        /// <summary>
        /// Path.GetFullPath canonicalization. Any exception (illegal
        /// characters, wildcards, a second colon, unsupported format) fails
        /// closed as Unsafe - it is never treated as "nothing found".
        /// </summary>
        private static int Canonicalize(string value, string label, out string full, out string error)
        {
            full = null;
            error = null;
            try
            {
                full = Path.GetFullPath(value);
            }
            catch (Exception ex)
            {
                error = label + ": cannot safely normalize the path (Path.GetFullPath failed: " + ex.GetType().Name + ")";
                return Unsafe;
            }
            return Valid;
        }

        /// <summary>
        /// QueryDosDevice drive check for one path: the drive letter must map
        /// to a local harddisk volume. SUBST/mapped letters ("\??\..." targets)
        /// and network/optical redirectors are rejected; a tool failure fails
        /// closed. No subst/fsutil/findstr executable, no PATH dependency.
        /// </summary>
        private static int CheckDrive(string fullPath, string label, out string error)
        {
            error = null;
            const int BufferChars = 4096;
            IntPtr buffer = Marshal.AllocHGlobal(BufferChars * 2);
            string targets;
            uint n;
            try
            {
                n = UnsafeNative.QueryDosDeviceW(fullPath.Substring(0, 2), buffer, BufferChars);
                if (n == 0)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == 2)
                    {
                        error = label + ": the drive letter does not exist or is not usable";
                        return Rejected;
                    }
                    error = label + ": cannot verify the drive (QueryDosDevice failed with error " + err + ")";
                    return Unsafe;
                }
                if (n > BufferChars) n = (uint)BufferChars;
                targets = Marshal.PtrToStringUni(buffer, (int)n);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }

            string[] entries = targets.Split('\0');
            bool substOrMapped = false;
            bool localVolume = false;
            for (int i = 0; i < entries.Length; i++)
            {
                string entry = entries[i];
                if (entry == null || entry.Length == 0) continue;
                if (entry.StartsWith("\\??\\")) substOrMapped = true;
                if (IsLocalHarddiskVolume(entry)) localVolume = true;
            }
            if (substOrMapped)
            {
                error = label + ": SUBST or mapped drive letters are rejected";
                return Rejected;
            }
            if (!localVolume)
            {
                error = label + ": the drive is not a local harddisk volume (network/optical drive letters are rejected)";
                return Rejected;
            }
            return Valid;
        }

        private static bool IsLocalHarddiskVolume(string deviceTarget)
        {
            if (deviceTarget.Length <= LocalVolumePrefix.Length) return false;
            if (!deviceTarget.StartsWith(LocalVolumePrefix)) return false;
            string digits = deviceTarget.Substring(LocalVolumePrefix.Length);
            for (int i = 0; i < digits.Length; i++)
            {
                if (digits[i] < '0' || digits[i] > '9') return false;
            }
            return true;
        }

        /// <summary>
        /// Component walk plus GetLongPathName normalization for one path.
        /// Every EXISTING component of the destination and of both evidence
        /// roots is checked for FileAttributes.ReparsePoint (junction,
        /// symlink, cloud placeholder); an existing component that is a file
        /// is rejected; a nonexistent tail falls back to the nearest existing
        /// ancestor and is carried along verbatim from the canonical form.
        /// </summary>
        private static int WalkAndNormalize(string fullPath, string label, out string normalized, out string error)
        {
            normalized = null;
            error = null;

            string[] comps = fullPath.Substring(3).Split('\\');
            string prefix = fullPath.Substring(0, 3); // "X:\"

            // drive root: the volume exists (CheckDrive passed), so a failure
            // to read its attributes can never mean "not found" - fail closed
            uint raw = UnsafeNative.GetFileAttributesW(prefix);
            if (raw == UnsafeNative.InvalidFileAttributes)
            {
                int err = Marshal.GetLastWin32Error();
                error = label + ": cannot read the drive root attributes (error " + err + ")";
                return Unsafe;
            }
            FileAttributes rootAttributes = (FileAttributes)raw;
            if ((rootAttributes & FileAttributes.ReparsePoint) != 0)
            {
                error = label + ": the drive root is a reparse point";
                return Rejected;
            }
            if ((rootAttributes & FileAttributes.Directory) == 0)
            {
                error = label + ": the drive root is not a directory";
                return Rejected;
            }

            int verified = 0;
            for (int i = 0; i < comps.Length; i++)
            {
                // the root prefix "X:\" already ends with a separator; every
                // accumulated prefix after it does not
                string candidate = prefix[prefix.Length - 1] == '\\'
                    ? prefix + comps[i]
                    : prefix + "\\" + comps[i];
                raw = UnsafeNative.GetFileAttributesW(candidate);
                if (raw == UnsafeNative.InvalidFileAttributes)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == 2 || err == 3)
                    {
                        // nonexistent tail: stop, the remaining components are
                        // checked as text only (nearest existing ancestor)
                        break;
                    }
                    error = label + ": cannot read the path attributes (error " + err + ")";
                    return Unsafe;
                }
                FileAttributes attr = (FileAttributes)raw;
                if ((attr & FileAttributes.ReparsePoint) != 0)
                {
                    error = label + ": the path passes through a junction, symlink or reparse point";
                    return Rejected;
                }
                if ((attr & FileAttributes.Directory) == 0)
                {
                    error = label + ": a path component is an existing file, not a directory";
                    return Rejected;
                }
                prefix = candidate;
                verified = i + 1;
            }

            // expand short names of the existing prefix: the long form is the
            // comparison basis; a short name is never an install directory
            StringBuilder sb = new StringBuilder(1024);
            uint n = UnsafeNative.GetLongPathNameW(prefix, sb, 1024);
            if (n == 0)
            {
                int err = Marshal.GetLastWin32Error();
                error = label + ": cannot expand the existing path prefix (GetLongPathName failed with error " + err + ")";
                return Unsafe;
            }
            if (n >= 1024)
            {
                sb = new StringBuilder((int)n + 2);
                uint n2 = UnsafeNative.GetLongPathNameW(prefix, sb, (uint)sb.Capacity);
                if (n2 == 0 || n2 >= (uint)sb.Capacity)
                {
                    error = label + ": cannot expand the existing path prefix (GetLongPathName buffer failed)";
                    return Unsafe;
                }
                n = n2;
            }
            // the marshaled StringBuilder must hold exactly the reported
            // length (GetLongPathName writes no embedded NULs); a mismatch
            // means the result cannot be trusted - fail closed
            if (n != (uint)sb.Length)
            {
                error = label + ": cannot expand the existing path prefix (GetLongPathName length mismatch)";
                return Unsafe;
            }
            string longPrefix = sb.ToString(0, (int)n);

            StringBuilder norm = new StringBuilder(longPrefix);
            for (int i = verified; i < comps.Length; i++)
            {
                if (norm.Length > 0 && norm[norm.Length - 1] != '\\') norm.Append('\\');
                norm.Append(comps[i]);
            }
            normalized = norm.ToString();
            return Valid;
        }

        /// <summary>
        /// The destination must not equal, be inside, or contain either
        /// evidence root (case-insensitive, on normalized long paths).
        /// </summary>
        private static int CheckOverlap(string destination, string evidence, string destLabel, string evidenceLabel, out string error)
        {
            error = null;
            if (string.Compare(destination, evidence, StringComparison.OrdinalIgnoreCase) == 0)
            {
                error = destLabel + " is the same directory as the " + evidenceLabel + " evidence root";
                return Rejected;
            }
            if (StartsWithSegment(destination, evidence))
            {
                error = destLabel + " is inside the " + evidenceLabel + " evidence root";
                return Rejected;
            }
            if (StartsWithSegment(evidence, destination))
            {
                error = destLabel + " is above the " + evidenceLabel + " evidence root and would contain it";
                return Rejected;
            }
            return Valid;
        }

        /// <summary>
        /// True when s begins with prefix as a whole path segment (the next
        /// character is a separator, or prefix already ends with one, which
        /// covers a drive root).
        /// </summary>
        private static bool StartsWithSegment(string s, string prefix)
        {
            if (prefix.Length == 0) return false;
            if (s.Length <= prefix.Length) return false;
            if (string.Compare(s, 0, prefix, 0, prefix.Length, StringComparison.OrdinalIgnoreCase) != 0) return false;
            return s[prefix.Length] == '\\' || prefix[prefix.Length - 1] == '\\';
        }
    }

    /// <summary>
    /// NetGuardSetup.exe entry point. The visual GUI is implemented by a later
    /// task; this file provides the --validate-dest headless entry that
    /// install.cmd calls with NG_INSTALL_DEST/NG_VAULT/NG_STAG.
    /// </summary>
    public static class NetGuardSetup
    {
        public static int Main(string[] args)
        {
            return RunValidateDestCli(args);
        }

        /// <summary>
        /// The production CLI entry (also invoked directly by the test bundle
        /// so the tests exercise the exact production code path).
        /// </summary>
        public static int RunValidateDestCli(string[] args)
        {
            if (args == null || args.Length != 1 || args[0] != "--validate-dest")
            {
                Console.WriteLine(
                    "NetGuardSetup usage: NetGuardSetup.exe --validate-dest " +
                    "(inputs NG_INSTALL_DEST, NG_VAULT, NG_STAG; exit codes: 0 valid, 11 rejected, 12 cannot safely validate)");
                return 2;
            }

            string destination = Environment.GetEnvironmentVariable("NG_INSTALL_DEST");
            string vault = Environment.GetEnvironmentVariable("NG_VAULT");
            string staging = Environment.GetEnvironmentVariable("NG_STAG");

            string error;
            int rc = DestValidator.Validate(destination, vault, staging, out error);
            if (rc == DestValidator.Valid)
                Console.WriteLine("[OK] setup destination is valid");
            else if (rc == DestValidator.Rejected)
                Console.WriteLine("[X] setup destination rejected: " + error);
            else
                Console.WriteLine("[!] setup destination cannot be safely validated: " + error);
            return rc;
        }
    }
}
