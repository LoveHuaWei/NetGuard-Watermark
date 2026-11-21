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
// Validation rules (spec section 2 and section 5, all fail-closed):
//   - only local drive-letter absolute directories; relative, UNC, root,
//     device, empty, whitespace and newline inputs are rejected;
//   - spaces, parentheses and non-ASCII (Chinese) names are preserved and
//     accepted; the documented conservative metacharacters
//     " ' ` & < > | % ! ^  are rejected for the USER-CHOSEN DESTINATION.
//     Vault/Staging are system-derived values passed through environment
//     variables and never spliced into a command line, so the evidence
//     roots keep the control-character, shape, reparse, SUBST, drive and
//     overlap checks but accept normal profile-name characters
//     (apostrophe, backtick, etc.);
//   - ".." traversal, "." components, component-final "." or " ", doubled
//     separators and 8.3 short-name alias input (~ followed by a digit) are
//     rejected textually so a normalized alias cannot slip through;
//   - reserved DOS device names (NUL, CON, PRN, AUX, COM1-9, LPT1-9,
//     including the reserved-name-with-extension forms Win32 requires) are
//     rejected as path components of all three inputs, textually before any
//     filesystem access - the validator never depends on GetFileAttributesW
//     or GetFullPath behavior for device paths;
//   - Path.GetFullPath canonicalizes, GetLongPathName expands the resolvable
//     existing prefix (short names are an alias oracle only, never the
//     install directory), and the destination is compared with both evidence
//     roots for equality, containment and ancestry;
//   - the overlap comparison is by VOLUME IDENTITY, not drive-letter text:
//     the QueryDosDevice \Device\HarddiskVolumeN targets are retained for
//     each of the three paths, and when the destination shares a volume
//     with Vault/Staging the paths BELOW the drive letter are compared, so a
//     second drive letter mapped directly to the same volume (raw
//     DefineDosDevice device target) cannot hide an equal/inside/above
//     overlap. SUBST/mapped (\??\) letters are still rejected first;
//     network-mapped evidence roots and non-harddisk destination volumes
//     are deliberately unsupported in this delivery (rejected, never
//     silently accepted);
//   - every existing component of the destination and of both evidence roots
//     is checked for FileAttributes.ReparsePoint (junction, symlink, cloud
//     placeholder); a nonexistent tail falls back to the nearest existing
//     ancestor;
//   - QueryDosDevice identifies SUBST/mapped drive letters and non-local
//     volumes for the destination, Vault and Staging drives - no subst/fsutil/
//     findstr executable and no PATH dependency;
//   - any normalization or read failure fails closed (12), never accepted.
//
// install.cmd contract (Task 2, spec section 5): NG_VAULT and NG_STAG must be
// overwritten unconditionally from %ALLUSERSPROFILE%/%LOCALAPPDATA%
// immediately before --validate-dest runs (never "if not defined" - a stale
// value from an earlier run must never survive), and exit code 12 aborts the
// install without any default-directory fallback. Final review fix (v3.3.1):
// an UNELEVATED interactive admin run DEFERS the 12 through NGD_PENDING12 to
// the normal self-elevation and re-validates there (the hardened machine Vault
// is unreadable while unelevated on a machine with an existing admin
// install); elevated/SYSTEM contexts and user mode still abort 12 immediately
// - this closes a fail-closed hole, it never skips the validation.
//
// .NET 3.5 / C# 3 only: no async/await, no Task, no LINQ. Task 3 adds the
// single-page WinForms wizard and the one-shot elevation flow on top of this
// shared core: the wizard prechecks through the same DestValidator, launches
// the existing install.cmd (never a second install engine) and passes the
// directory only through NG_INSTALL_DEST. Task 3 fix 1 moves that entire
// install orchestration into the non-UI InstallOrchestrator behind injectable
// process/elevation/store/site/precheck/progress seams (same flow, same
// messages) so the tests observe the real production call sequence, and
// redacts any secret-marker log line with the fixed [REDACTED] marker as a
// whole line - no prefix is preserved. Real UI/UAC/runas/XP/DPI runs are
// not_run for this task.
// ============================================================================

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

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

        // QueryDosDevice buffer size (TCHARs). The size parameter is the
        // overflow fail-close test seam; production always passes this value.
        private const int DriveBufferChars = 4096;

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
            // access, so a forged value never reaches a probe. The shell
            // metacharacter restriction applies to the user-chosen
            // destination only: Vault/Staging are system-derived values that
            // are passed through environment variables and never spliced
            // into a command line, so evidence roots keep the
            // control-character and shape rules but accept normal
            // profile-name characters (apostrophe, backtick, etc.)
            int rc = CheckText(destination, "destination", true, out error);
            if (rc != 0) return rc;
            rc = CheckText(vault, "vault", false, out error);
            if (rc != 0) return rc;
            rc = CheckText(staging, "staging", false, out error);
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
            // three paths (spec: destination, Vault and Staging drives). The
            // resolved \Device\HarddiskVolumeN targets are retained as the
            // VOLUME IDENTITY of each path for the overlap comparison below.
            List<string> destinationVolumes;
            List<string> vaultVolumes;
            List<string> stagingVolumes;
            rc = CheckDrive(fullDestination, "destination", DriveBufferChars, out destinationVolumes, out error);
            if (rc != 0) return rc;
            rc = CheckDrive(fullVault, "vault", DriveBufferChars, out vaultVolumes, out error);
            if (rc != 0) return rc;
            rc = CheckDrive(fullStaging, "staging", DriveBufferChars, out stagingVolumes, out error);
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
            // evidence root - compared by volume identity, not drive letters
            rc = CheckOverlap(normDestination, destinationVolumes, normVault, vaultVolumes,
                "destination", "vault", out error);
            if (rc != 0) return rc;
            rc = CheckOverlap(normDestination, destinationVolumes, normStaging, stagingVolumes,
                "destination", "staging", out error);
            if (rc != 0) return rc;

            return Valid;
        }

        /// <summary>
        /// Textual shape rules, applied before any filesystem access. Only a
        /// "X:\component" local absolute directory passes; every rejection
        /// here is deterministic and needs no probing. Reserved DOS device
        /// names are rejected as components. The metacharacter restriction
        /// applies only when <paramref name="rejectMetacharacters"/> is true
        /// (the user-chosen destination); system-derived evidence roots accept
        /// normal profile-name characters because they never enter a command
        /// line.
        /// </summary>
        private static int CheckText(string value, string label, bool rejectMetacharacters, out string error)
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
                if (rejectMetacharacters)
                {
                    for (int m = 0; m < MetaChars.Length; m++)
                    {
                        if (c == MetaChars[m])
                        {
                            error = label + ": shell/PowerShell metacharacters are rejected";
                            return Rejected;
                        }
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
                    if (IsReservedDosName(value.Substring(start, len)))
                    {
                        error = label + ": reserved DOS device names (NUL/CON/PRN/AUX/COM1-9/LPT1-9) are rejected as path components";
                        return Rejected;
                    }
                    start = i + 1;
                }
            }
            return Valid;
        }

        /// <summary>
        /// Win32 reserves NUL, CON, PRN, AUX, COM1-9 and LPT1-9 as device
        /// names even with an extension ("CON.txt" is the console). The base
        /// name before the first dot is matched case-insensitively; trailing
        /// dots/spaces inside the base are trimmed the way Win32 strips them
        /// before matching (covers forms like "CON .txt"). This is decided
        /// textually so the validator never depends on filesystem behavior
        /// for device paths.
        /// </summary>
        private static bool IsReservedDosName(string component)
        {
            if (component == null || component.Length == 0) return false;
            int dot = component.IndexOf('.');
            string basename = dot < 0 ? component : component.Substring(0, dot);
            int end = basename.Length;
            while (end > 0 && (basename[end - 1] == '.' || basename[end - 1] == ' ')) end--;
            if (end == 0) return false;
            if (end != basename.Length) basename = basename.Substring(0, end);
            if (basename.Length == 3)
            {
                if (string.Compare(basename, "CON", StringComparison.OrdinalIgnoreCase) == 0) return true;
                if (string.Compare(basename, "NUL", StringComparison.OrdinalIgnoreCase) == 0) return true;
                if (string.Compare(basename, "PRN", StringComparison.OrdinalIgnoreCase) == 0) return true;
                if (string.Compare(basename, "AUX", StringComparison.OrdinalIgnoreCase) == 0) return true;
                return false;
            }
            if (basename.Length == 4)
            {
                char c0 = char.ToUpperInvariant(basename[0]);
                char c1 = char.ToUpperInvariant(basename[1]);
                char c2 = char.ToUpperInvariant(basename[2]);
                char d = basename[3];
                bool digit = d >= '1' && d <= '9';
                if (c0 == 'C' && c1 == 'O' && c2 == 'M' && digit) return true;
                if (c0 == 'L' && c1 == 'P' && c2 == 'T' && digit) return true;
            }
            return false;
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
        /// closed. No subst/fsutil/findstr executable, no PATH dependency. The
        /// resolved "\Device\HarddiskVolume&lt;digits&gt;" targets are returned
        /// as the path's VOLUME IDENTITY for the overlap comparison (a local
        /// volume maps its letter to the volume root only; a device target
        /// with anything but digits after the prefix - a subdirectory device
        /// target - is not accepted at all). A return value that does not fit
        /// the buffer can never be trusted as a complete target list (the cut
        /// list could hide a second volume identity from the overlap
        /// comparison), so it fails closed as Unsafe instead of being
        /// truncated. The buffer-size parameter is the overflow fail-close
        /// seam; production callers always pass DriveBufferChars.
        /// </summary>
        internal static int CheckDrive(string fullPath, string label, int bufferChars,
            out List<string> volumeTargets, out string error)
        {
            error = null;
            volumeTargets = new List<string>();
            if (bufferChars < 1) bufferChars = 1;
            IntPtr buffer = Marshal.AllocHGlobal(bufferChars * 2);
            string targets;
            uint n;
            try
            {
                n = UnsafeNative.QueryDosDeviceW(fullPath.Substring(0, 2), buffer, bufferChars);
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
                if (n > (uint)bufferChars)
                {
                    // v3.3.1 final review fix: never truncate - an incomplete
                    // target list could hide a volume identity from the overlap
                    // comparison
                    error = label + ": cannot verify the drive (QueryDosDevice returned " + n +
                        " of " + bufferChars + " chars - the target list would be truncated)";
                    return Unsafe;
                }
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
                if (IsLocalHarddiskVolume(entry))
                {
                    localVolume = true;
                    volumeTargets.Add(entry);
                }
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
        /// The destination must not equal, be inside, or contain the evidence
        /// root. The comparison is by VOLUME IDENTITY, not drive-letter text:
        /// each path's QueryDosDevice volume targets were retained by
        /// CheckDrive, and when the destination and the evidence root live on
        /// the same \Device\HarddiskVolumeN the paths BELOW the drive letter
        /// are compared (case-insensitively), so a second drive letter mapped
        /// directly to the same volume cannot hide an overlap that a plain
        /// drive-letter text comparison would miss. Volume identities that do
        /// not intersect can never contain one another.
        /// </summary>
        private static int CheckOverlap(string destination, List<string> destinationVolumes,
            string evidence, List<string> evidenceVolumes, string destLabel, string evidenceLabel, out string error)
        {
            error = null;
            if (!VolumesIntersect(destinationVolumes, evidenceVolumes)) return Valid;

            string destTail = TailAfterDrive(destination);
            string evidenceTail = TailAfterDrive(evidence);
            // drive roots cannot reach here (CheckText rejects them); the
            // empty-tail branches are defensive and reject rather than accept
            if (destTail.Length == 0 && evidenceTail.Length == 0)
            {
                error = destLabel + " is the same directory as the " + evidenceLabel + " evidence root";
                return Rejected;
            }
            if (destTail.Length == 0)
            {
                error = destLabel + " is above the " + evidenceLabel + " evidence root and would contain it";
                return Rejected;
            }
            if (evidenceTail.Length == 0)
            {
                error = destLabel + " is inside the " + evidenceLabel + " evidence root";
                return Rejected;
            }
            if (string.Compare(destTail, evidenceTail, StringComparison.OrdinalIgnoreCase) == 0)
            {
                error = destLabel + " is the same directory as the " + evidenceLabel + " evidence root";
                return Rejected;
            }
            if (StartsWithSegment(destTail, evidenceTail))
            {
                error = destLabel + " is inside the " + evidenceLabel + " evidence root";
                return Rejected;
            }
            if (StartsWithSegment(evidenceTail, destTail))
            {
                error = destLabel + " is above the " + evidenceLabel + " evidence root and would contain it";
                return Rejected;
            }
            return Valid;
        }

        /// <summary>
        /// True when the two volume-identity target sets share at least one
        /// \Device\HarddiskVolumeN entry.
        /// </summary>
        private static bool VolumesIntersect(List<string> a, List<string> b)
        {
            for (int i = 0; i < a.Count; i++)
            {
                for (int j = 0; j < b.Count; j++)
                {
                    if (string.Compare(a[i], b[j], StringComparison.OrdinalIgnoreCase) == 0) return true;
                }
            }
            return false;
        }

        /// <summary>
        /// The part of a normalized drive-absolute path below the drive
        /// prefix "X:\" ("" for a drive root). Because a checked local volume
        /// maps its letter to the volume root, equal tails on the same volume
        /// are the same physical directory.
        /// </summary>
        private static string TailAfterDrive(string normalizedPath)
        {
            if (normalizedPath == null || normalizedPath.Length <= 3) return "";
            return normalizedPath.Substring(3);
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

    // =====================================================================
    // Task 3: the visual wizard and the single elevation flow
    // =====================================================================
    //
    // Spec: docs/superpowers/specs/2026-11-19-visual-installer-design.md
    // (sections 3/4/5) and the 2026-11-20 shared-validation supplement. The
    // wizard never reimplements install logic: it prechecks the destination
    // through the SAME DestValidator, launches the existing install.cmd
    // through cmd.exe (/silent /elevated for admin mode, /silent /user for
    // user mode) and passes the directory ONLY through the NG_INSTALL_DEST
    // environment variable - it is never spliced into a command line.
    //
    // Single elevation: an unelevated admin-mode install restarts the wizard
    // ITSELF once through runas, carrying the destination as a QUOTED
    // argument of the wizard ("/install-admin \"C:\dest\""); the elevated
    // instance injects NG_INSTALL_DEST through ProcessStartInfo.
    // EnvironmentVariables before starting install.cmd, so no second UAC
    // prompt happens and the environment never needs to survive the
    // elevation boundary. A cancelled UAC prompt is reported as cancelled -
    // never as a user-mode success.
    //
    // User mode first checks HKLM\SOFTWARE\NetGuard InstallMode/Installed;
    // an existing admin install blocks the run. Success needs BOTH exit
    // code 0 and this run's log line "[RESULT] SUCCESS rc=0", so the
    // ALREADY_ADMIN exit 0 can never be misreported as success. The log is
    // read tail-only (bytes appended after the child started) and every
    // displayed line is sanitized: device secrets, credentials and
    // environment dumps are redacted, never shown.
    //
    // Closing the wizard does not uninstall anything: the child install.cmd
    // keeps running on its own, the wizard never kills it and never runs a
    // second rollback on top of the batch's own rollback result.
    // =====================================================================

    /// <summary>
    /// Install mode constants plus the pure planning helpers the wizard UI
    /// binds to (defaults, evidence paths and the shared-core precheck).
    /// </summary>
    public static class SetupFlow
    {
        public const string ModeAdmin = "admin";
        public const string ModeUser = "user";

        public static string DefaultDestination(string mode)
        {
            if (mode == ModeUser)
            {
                string home = Environment.GetEnvironmentVariable("LOCALAPPDATA");
                if (home == null || home.Length == 0)
                    home = Environment.GetEnvironmentVariable("USERPROFILE");
                if (home == null || home.Length == 0) home = ".";
                return Path.Combine(home, "NetGuardWatermark");
            }
            string all = Environment.GetEnvironmentVariable("ALLUSERSPROFILE");
            if (all == null || all.Length == 0)
                all = Environment.GetEnvironmentVariable("ProgramData");
            if (all == null || all.Length == 0) all = ".";
            return Path.Combine(all, "NetGuardWatermark");
        }

        /// <summary>The dedicated folder name used under a selected parent directory.</summary>
        public const string DefaultFolderName = "NetGuardWatermark";

        /// <summary>
        /// Normalizes a folder-dialog selection into the real install directory:
        /// a selected drive root (or any folder) always installs into a dedicated
        /// NetGuardWatermark folder inside it, so the wizard never points at a bare
        /// drive root (which the shared validator rejects) and never scatters the
        /// installation into a folder holding other content. A selection already
        /// named NetGuardWatermark is used as-is. Null/empty passes through so the
        /// caller's validation path reports it.
        /// </summary>
        public static string AppendDefaultFolder(string selected)
        {
            if (selected == null || selected.Length == 0) return selected;
            string p = selected.Trim();
            if (p.Length == 0) return selected;
            while (p.Length > 3 && p.EndsWith("\\")) p = p.Substring(0, p.Length - 1);
            string core = p.TrimEnd('\\');
            string name = null;
            try { name = Path.GetFileName(core); }
            catch { name = null; }
            if (name != null && name.Length > 0 &&
                string.Equals(name, DefaultFolderName, StringComparison.OrdinalIgnoreCase))
                return core;
            return core + "\\" + DefaultFolderName;
        }

        /// <summary>The machine Vault evidence root (admin mode).</summary>
        public static string VaultPath()
        {
            string all = Environment.GetEnvironmentVariable("ALLUSERSPROFILE");
            if (all == null || all.Length == 0)
                all = Environment.GetEnvironmentVariable("ProgramData");
            if (all == null || all.Length == 0) return null;
            return Path.Combine(Path.Combine(all, "NetGuard"), "Vault");
        }

        /// <summary>The per-user staging evidence root (user mode).</summary>
        public static string StagingPath()
        {
            string home = Environment.GetEnvironmentVariable("LOCALAPPDATA");
            if (home == null || home.Length == 0)
                home = Environment.GetEnvironmentVariable("USERPROFILE");
            if (home == null || home.Length == 0) return null;
            return Path.Combine(Path.Combine(Path.Combine(home, "NetGuard"), "Evidence"), "Staging");
        }

        /// <summary>
        /// The real evidence path explanation shown in the wizard for the
        /// selected mode (spec section 3): the admin mode names the machine
        /// Vault with the SYSTEM+Administrators protection, the user mode
        /// names the current-user staging root.
        /// </summary>
        public static string EvidenceExplanation(string mode)
        {
            if (mode == ModeUser)
                return "用户模式证据位置:当前用户暂存 " + StagingPath() +
                    " (证据加密保存在当前用户目录,当前用户可自行删除;不注册系统服务)";
            return "管理员模式证据位置:机器保管库 " + VaultPath() +
                " (仅 SYSTEM 与 Administrators 完全控制;注册系统服务,对全部用户生效)";
        }

        /// <summary>
        /// The wizard's pre-start destination check. It delegates to the ONE
        /// shared DestValidator with the same evidence roots install.cmd
        /// recomputes, so there is no second validation implementation. The
        /// three-argument overload lets the tests drive the same delegate
        /// through isolated temp roots instead of the real machine Vault.
        /// </summary>
        public static int PrecheckDestination(string destination, out string error)
        {
            return DestValidator.Validate(destination, VaultPath(), StagingPath(), out error);
        }

        public static int PrecheckDestination(string destination, string vault, string staging, out string error)
        {
            return DestValidator.Validate(destination, vault, staging, out error);
        }
    }

    /// <summary>
    /// Read access to the HKLM NetGuard markers install.cmd itself consults
    /// in its user-mode precheck. The registry-backed production store is
    /// deliberately thin; tests always inject a fake.
    /// </summary>
    public interface IAdminInstallStore
    {
        /// <summary>HKLM\SOFTWARE\NetGuard InstallMode (null when absent).</summary>
        string GetInstallMode();

        /// <summary>HKLM\SOFTWARE\NetGuard Installed (-1 when absent).</summary>
        int GetInstalled();
    }

    public sealed class RegistryAdminInstallStore : IAdminInstallStore
    {
        public string GetInstallMode()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard"))
                {
                    if (key == null) return null;
                    object value = key.GetValue("InstallMode");
                    return value == null ? null : value.ToString();
                }
            }
            catch
            {
                return null;
            }
        }

        public int GetInstalled()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard"))
                {
                    if (key == null) return -1;
                    object value = key.GetValue("Installed");
                    if (value == null) return -1;
                    if (value is int) return (int)value;
                    int parsed;
                    if (int.TryParse(value.ToString(), out parsed)) return parsed;
                    return -1;
                }
            }
            catch
            {
                return -1;
            }
        }
    }

    /// <summary>
    /// The user-mode precheck: an existing admin install (InstallMode=admin,
    /// case-insensitively, or Installed=1) blocks a user-mode install, the
    /// same way install.cmd's own ALREADY_ADMIN gate blocks it. A missing or
    /// unreadable marker does not block here - install.cmd's own gate and
    /// the SUCCESS-line double gate below still catch it.
    /// </summary>
    public static class UserModePrecheck
    {
        public static bool IsBlockedByAdminInstall(IAdminInstallStore store)
        {
            if (store == null) return false;
            string mode = store.GetInstallMode();
            if (mode != null && string.Compare(mode, "admin", StringComparison.OrdinalIgnoreCase) == 0)
                return true;
            return store.GetInstalled() == 1;
        }
    }

    /// <summary>
    /// Log redaction and the success gate. A line is success only when the
    /// child exited 0 AND this run's log tail carries the exact
    /// "[RESULT] SUCCESS rc=0" line install.cmd writes on a completed silent
    /// install - the ALREADY_ADMIN path also exits 0 but never writes it.
    /// Any line carrying a secret marker is replaced ENTIRELY by the fixed
    /// "[REDACTED]" marker: no prefix is preserved, because the secret can
    /// appear anywhere on the line (before the first "=", after normal keys,
    /// with several "=" signs) and a prefix-preserving redaction would keep
    /// displaying it.
    /// </summary>
    public static class InstallLog
    {
        public const string SuccessLine = "[RESULT] SUCCESS rc=0";

        // values with these markers are never displayed (device secrets,
        // registry secrets, credentials, watch provisioning material)
        private static readonly string[] SecretKeywords = new string[]
        {
            "SECRET", "PASSWORD", "TOKEN", "CREDENTIAL", "NG_WATCH_"
        };

        public static string[] SanitizeLines(string[] lines)
        {
            if (lines == null) return new string[0];
            string[] result = new string[lines.Length];
            for (int i = 0; i < lines.Length; i++)
                result[i] = SanitizeLine(lines[i]);
            return result;
        }

        public static string SanitizeLine(string line)
        {
            if (line == null) return "";
            string upper = line.ToUpperInvariant();
            for (int i = 0; i < SecretKeywords.Length; i++)
            {
                if (upper.IndexOf(SecretKeywords[i]) >= 0)
                    return "[REDACTED]"; // the whole line goes: no prefix is preserved
            }
            if (LooksLikeEnvironmentDump(line))
                return "[REDACTED environment value]";
            if (line.Length > 2000)
                return line.Substring(0, 2000) + " ...[truncated]";
            return line;
        }

        public static bool ParseSuccess(int exitCode, string[] thisRunLogLines)
        {
            if (exitCode != 0) return false;
            if (thisRunLogLines == null) return false;
            for (int i = 0; i < thisRunLogLines.Length; i++)
            {
                string line = thisRunLogLines[i] == null ? "" : thisRunLogLines[i].Trim();
                if (line == SuccessLine) return true;
            }
            return false;
        }

        /// <summary>
        /// "NAME=VALUE" with an ALL-CAPS name (digits/underscore, optional
        /// "(x86)" suffix) is a `set` environment dump line. install.cmd log
        /// keys are lowercase (phase, mode, dest, user), so no real install
        /// log line matches this shape.
        /// </summary>
        private static bool LooksLikeEnvironmentDump(string line)
        {
            int eq = line.IndexOf('=');
            if (eq < 2) return false;
            int end = eq;
            if (end >= 5 && line[end - 1] == ')' &&
                string.Compare(line, end - 5, "(x86)", 0, 5, StringComparison.OrdinalIgnoreCase) == 0)
                end -= 5;
            if (end < 2) return false;
            for (int i = 0; i < end; i++)
            {
                char c = line[i];
                if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
                    return false;
            }
            return true;
        }
    }

    /// <summary>
    /// Child process construction for the wizard. The destination travels
    /// ONLY through the NG_INSTALL_DEST environment variable; the command
    /// line carries nothing but the quoted script path and the fixed mode
    /// flags.
    /// </summary>
    public static class InstallLauncher
    {
        public const string DestEnvVar = "NG_INSTALL_DEST";
        public const string UiEnvVar = "NG_INSTALL_UI";
        public const string ContinueAdminArg = "/install-admin";

        public static string BuildCmdArguments(string mode, string installCmdPath)
        {
            if (installCmdPath == null || installCmdPath.Length == 0)
                throw new ArgumentException("installCmdPath is required");
            if (installCmdPath.IndexOf('"') >= 0)
                throw new ArgumentException("install.cmd path must not contain quotes");
            string modeArgs = mode == SetupFlow.ModeUser ? "/silent /user" : "/silent /elevated";
            return "/c \"\"" + installCmdPath + "\" " + modeArgs + "\"";
        }

        public static ProcessStartInfo BuildInstallStart(string mode, string installCmdPath, string destination)
        {
            if (destination == null || destination.Length == 0)
                throw new ArgumentException("destination is required");
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            psi.Arguments = BuildCmdArguments(mode, installCmdPath);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.EnvironmentVariables[DestEnvVar] = destination;
            psi.EnvironmentVariables[UiEnvVar] = "1";
            return psi;
        }

        /// <summary>
        /// The one-shot self elevation restart: the wizard relaunches ITSELF
        /// with the runas verb, carrying the already-validated destination as
        /// a QUOTED argument of the wizard (the validator rejects quotes, so
        /// the quoted form is always well formed).
        /// </summary>
        public static ProcessStartInfo BuildRunasRestart(string setupExePath, string destination)
        {
            if (setupExePath == null || setupExePath.Length == 0)
                throw new ArgumentException("setupExePath is required");
            if (destination == null || destination.Length == 0)
                throw new ArgumentException("destination is required");
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = setupExePath;
            psi.Arguments = ContinueAdminArg + " \"" + destination + "\"";
            psi.Verb = "runas";
            psi.UseShellExecute = true;
            return psi;
        }
    }

    /// <summary>Win32 error classification for the UAC prompt.</summary>
    public static class UacResult
    {
        public const int CancelledNativeError = 1223;

        public static bool IsCancelled(int nativeErrorCode)
        {
            return nativeErrorCode == CancelledNativeError;
        }
    }

    /// <summary>
    /// Single-instance guard behind the "no repeated launch" rule: one
    /// wizard per session, including the elevated continuation instance.
    /// It implements <see cref="ISingleInstanceLock"/> so the install
    /// orchestrator below can release it for the elevated continuation and
    /// re-acquire it when UAC is cancelled - the behavior itself is unchanged.
    /// </summary>
    public sealed class SingleInstanceGuard : ISingleInstanceLock
    {
        private readonly Mutex mutex;
        private bool held;

        public SingleInstanceGuard(string name)
        {
            mutex = new Mutex(false, name);
        }

        public bool TryAcquire()
        {
            if (held) return true;
            try
            {
                held = mutex.WaitOne(TimeSpan.Zero, false);
            }
            catch (AbandonedMutexException)
            {
                // the previous holder died; the wait completed and we own it
                held = true;
            }
            catch
            {
                held = false;
            }
            return held;
        }

        public void Release()
        {
            if (!held) return;
            try
            {
                mutex.ReleaseMutex();
            }
            catch
            {
            }
            held = false;
        }
    }

    /// <summary>
    /// Tail-only reader for %TEMP%\NetGuard_install.log. Begin captures the
    /// file length BEFORE the child starts, so only bytes appended by THIS
    /// run are ever parsed or shown: a previous run's [RESULT] line can
    /// never fake this run's success. A line still being written is held
    /// back until its newline arrives; ReadFinalLines drains the remaining
    /// unterminated tail after the child exited.
    /// </summary>
    public sealed class InstallLogTail
    {
        private const int MaxChunkBytes = 4 * 1024 * 1024;

        private readonly string logPath;
        private readonly Encoding encoding;
        private long offset;

        public static InstallLogTail Begin(string logPath)
        {
            long length = 0;
            try
            {
                FileInfo info = new FileInfo(logPath);
                if (info.Exists) length = info.Length;
            }
            catch
            {
            }
            return new InstallLogTail(logPath, length);
        }

        private InstallLogTail(string logPath, long offset)
        {
            this.logPath = logPath;
            this.offset = offset;
            this.encoding = Encoding.Default;
        }

        public string[] ReadNewLines()
        {
            return Read(false);
        }

        public string[] ReadFinalLines()
        {
            return Read(true);
        }

        private string[] Read(bool final)
        {
            List<string> lines = new List<string>();
            try
            {
                long length;
                try
                {
                    FileInfo info = new FileInfo(logPath);
                    if (!info.Exists) return lines.ToArray();
                    length = info.Length;
                }
                catch
                {
                    return lines.ToArray();
                }
                if (length <= offset) return lines.ToArray();

                long want = length - offset;
                if (want > MaxChunkBytes) want = MaxChunkBytes;
                byte[] buffer = new byte[(int)want];
                int read = 0;
                using (FileStream stream = new FileStream(logPath, FileMode.Open,
                    FileAccess.Read, FileShare.ReadWrite))
                {
                    stream.Seek(offset, SeekOrigin.Begin);
                    while (read < buffer.Length)
                    {
                        int n = stream.Read(buffer, read, buffer.Length - read);
                        if (n <= 0) break;
                        read += n;
                    }
                }
                int limit = read;
                if (!final)
                {
                    int lastNewline = -1;
                    for (int i = 0; i < read; i++)
                        if (buffer[i] == 10) lastNewline = i;
                    if (lastNewline < 0) return lines.ToArray();
                    limit = lastNewline + 1;
                }
                if (limit <= 0) return lines.ToArray();
                offset += limit;
                byte[] complete = new byte[limit];
                Array.Copy(buffer, 0, complete, 0, limit);
                string text = encoding.GetString(complete);
                string[] parts = text.Split('\n');
                for (int i = 0; i < parts.Length; i++)
                {
                    string line = parts[i];
                    if (line.EndsWith("\r")) line = line.Substring(0, line.Length - 1);
                    if (line.Length > 0) lines.Add(line);
                }
            }
            catch
            {
            }
            return lines.ToArray();
        }
    }

    /// <summary>
    /// The elevation decision as one pure function: admin mode without
    /// elevation restarts itself once through runas, an already elevated
    /// admin mode runs the install directly (no second UAC), user mode needs
    /// no elevation but is blocked when an admin install already exists.
    /// DecideAfterPrecheck then gates the DESTINATION: a rejection (11) is a
    /// hard stop in every context, while an "cannot safely validate" (12) in
    /// an UNELEVATED admin mode - the hardened machine Vault is unreadable
    /// while unelevated on a machine with an existing admin install - is
    /// re-checked by the elevated instance (which can read the Vault) and by
    /// install.cmd itself, instead of blocking a legitimate admin upgrade.
    /// Every other 12 stays a fail-closed stop.
    /// </summary>
    public static class InstallPlan
    {
        public const string PlanRunasRestart = "runas-restart";
        public const string PlanRunInstall = "run-install";
        public const string PlanBlockedAdminExists = "blocked-admin-exists";
        public const string PlanInvalidDestination = "invalid-destination";
        public const string PlanIndeterminateElevation = "indeterminate-elevation";

        public static string Decide(string mode, bool currentProcessElevated, bool adminInstallExists)
        {
            if (mode == SetupFlow.ModeUser)
                return adminInstallExists ? PlanBlockedAdminExists : PlanRunInstall;
            return currentProcessElevated ? PlanRunInstall : PlanRunasRestart;
        }

        public static string DecideAfterPrecheck(string mode, bool currentProcessElevated, int precheckRc)
        {
            if (precheckRc == DestValidator.Unsafe &&
                mode != SetupFlow.ModeUser && !currentProcessElevated)
                return PlanIndeterminateElevation;
            return precheckRc == DestValidator.Valid ? PlanRunInstall : PlanInvalidDestination;
        }
    }

    /// <summary>
    /// Whether the current process already holds an Administrator token - the
    /// "no second UAC" gate for the admin mode.
    /// </summary>
    public static class ElevationCheck
    {
        public static bool IsCurrentProcessElevated()
        {
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    WindowsPrincipal principal = new WindowsPrincipal(identity);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }
    }

    /// <summary>
    /// NetGuardSetup.exe entry point. --validate-dest is the headless entry
    /// install.cmd calls; no arguments opens the wizard GUI; the
    /// /install-admin "destination" form is the elevated continuation the
    /// unelevated wizard starts exactly once through runas.
    /// </summary>
    public static class NetGuardSetup
    {
        [STAThread]
        public static int Main(string[] args)
        {
            if (args != null && args.Length == 1 && args[0] == "--validate-dest")
                return RunValidateDestCli(args);
            return RunWizard(args);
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

        /// <summary>
        /// The wizard GUI entry. One wizard per session (single-instance
        /// mutex, also covering the elevated continuation), native WinForms.
        /// </summary>
        public static int RunWizard(string[] args)
        {
            bool continuation = args != null && args.Length == 2
                && args[0] == InstallLauncher.ContinueAdminArg;
            if (!continuation && args != null && args.Length > 0)
            {
                Console.WriteLine(
                    "NetGuardSetup usage: NetGuardSetup.exe [GUI] | " +
                    InstallLauncher.ContinueAdminArg + " \"directory\" | --validate-dest");
                return 2;
            }

            SingleInstanceGuard guard = new SingleInstanceGuard("Local\\NetGuardSetupWizardInstance");
            if (!guard.TryAcquire())
            {
                MessageBox.Show("NetGuard 安装器已在运行。", "NetGuard 安装器",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }
            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                string destination = continuation ? args[1] : null;
                using (WizardForm form = new WizardForm(destination, guard))
                {
                    Application.Run(form);
                }
                return 0;
            }
            finally
            {
                guard.Release();
            }
        }
    }

    // =====================================================================
    // Task 3 fix 1: the non-UI install orchestrator. The wizard form's
    // install flow (plan -> precheck -> single elevation -> child install
    // -> tail-only log -> double-gated success) lives here, driven entirely
    // through injectable seams (process launcher, elevation, HKLM store,
    // single-instance lock, install site/log paths, destination precheck and
    // a progress sink), so the tests observe the exact production call
    // sequence with fakes and no UI is ever required. The orchestrator never
    // kills the child and never deletes or rolls anything back: closing the
    // wizard leaves the child running on its own.
    // =====================================================================

    /// <summary>Result of one install start attempt.</summary>
    public enum StartResult
    {
        /// <summary>Nothing is running (invalid destination, block, missing elevation, cancelled/failed UAC).</summary>
        NotStarted,
        /// <summary>The install.cmd child is running on the background worker.</summary>
        InstallRunning,
        /// <summary>The elevated continuation was started; the caller closes.</summary>
        ElevationRestarted
    }

    /// <summary>
    /// The child install.cmd process handle. Kill exists on the interface
    /// only so tests can prove the orchestrator NEVER calls it.
    /// </summary>
    public interface IChildProcessHandle : IDisposable
    {
        bool HasExited { get; }
        int ExitCode { get; }
        void Kill();
    }

    /// <summary>
    /// Process creation seam: the install.cmd child and the runas self
    /// restart both go through here.
    /// </summary>
    public interface IProcessLauncher
    {
        /// <summary>Starts the install.cmd child (cmd.exe /c ... install.cmd ...).</summary>
        IChildProcessHandle StartInstallChild(ProcessStartInfo psi);

        /// <summary>
        /// Starts the runas self-restart. A cancelled UAC prompt surfaces as
        /// Win32Exception 1223 exactly like Process.Start does.
        /// </summary>
        void StartElevatedRestart(ProcessStartInfo psi);
    }

    /// <summary>Whether the current process already holds an Administrator token.</summary>
    public interface IElevationSource
    {
        bool IsElevated();
    }

    /// <summary>The single-instance mutex the wizard holds for its session.</summary>
    public interface ISingleInstanceLock
    {
        bool TryAcquire();
        void Release();
    }

    /// <summary>
    /// Filesystem facts the orchestrator needs: where install.cmd lives,
    /// whether it exists, and where the install log grows. Production reads
    /// the real locations; tests inject isolated paths so no production log
    /// is ever touched.
    /// </summary>
    public interface IInstallSite
    {
        string InstallCmdPath { get; }
        bool InstallCmdExists();
        string InstallLogPath { get; }
    }

    /// <summary>The shared-core destination precheck the wizard runs first.</summary>
    public interface IDestinationPrecheck
    {
        int Check(string destination, out string error);
    }

    /// <summary>
    /// Progress sink: the wizard's own messages, the sanitized child log
    /// lines, status text and the final install result.
    /// </summary>
    public interface IInstallProgress
    {
        void Log(string line);
        void Status(string text);
        void Finished(bool success, int exitCode);
    }

    /// <summary>
    /// The production install orchestration the wizard form drives. This is
    /// the same flow the form ran inline before Task 3 fix 1, message for
    /// message; it only moved behind injectable seams so the tests can
    /// observe the real call sequence.
    /// </summary>
    public sealed class InstallOrchestrator
    {
        /// <summary>Production child-output poll interval in milliseconds.</summary>
        public const int DefaultPollMilliseconds = 300;

        private readonly IProcessLauncher launcher;
        private readonly IElevationSource elevation;
        private readonly IAdminInstallStore adminStore;
        private readonly ISingleInstanceLock singleInstance;
        private readonly IInstallSite site;
        private readonly IInstallProgress progress;
        private readonly IDestinationPrecheck precheck;
        private readonly string selfExePath;
        private readonly int pollMilliseconds;

        public InstallOrchestrator(IProcessLauncher launcher, IElevationSource elevation,
            IAdminInstallStore adminStore, ISingleInstanceLock singleInstance, IInstallSite site,
            IInstallProgress progress, IDestinationPrecheck precheck, string selfExePath,
            int pollMilliseconds)
        {
            if (launcher == null) throw new ArgumentException("launcher is required");
            if (elevation == null) throw new ArgumentException("elevation is required");
            if (adminStore == null) throw new ArgumentException("adminStore is required");
            if (site == null) throw new ArgumentException("site is required");
            if (progress == null) throw new ArgumentException("progress is required");
            if (precheck == null) throw new ArgumentException("precheck is required");
            if (selfExePath == null || selfExePath.Length == 0)
                throw new ArgumentException("selfExePath is required");
            this.launcher = launcher;
            this.elevation = elevation;
            this.adminStore = adminStore;
            this.singleInstance = singleInstance;
            this.site = site;
            this.progress = progress;
            this.precheck = precheck;
            this.selfExePath = selfExePath;
            this.pollMilliseconds = pollMilliseconds < 1 ? 1 : pollMilliseconds;
        }

        /// <summary>
        /// One install start attempt: the HKLM user-mode block, the shared-core
        /// destination precheck, the single elevation decision and the child
        /// install.cmd launch - the exact sequence the wizard form drives.
        /// Final review fix (v3.3.1): in USER mode the HKLM existing-admin
        /// block is consulted BEFORE the destination precheck and stops the run
        /// there, so a machine with an existing admin install shows the block
        /// message and starts zero processes even when the hardened machine
        /// Vault also makes the destination undecidable (rc 12) while
        /// unelevated. Admin mode never consults the store for the destination
        /// decision (its Decide branches ignore the result), so a rejected
        /// admin destination never queries HKLM.
        /// </summary>
        public StartResult StartInstall(string mode, string destination, bool adminContinuation)
        {
            bool elevated = elevation.IsElevated();

            if (mode == SetupFlow.ModeUser
                && UserModePrecheck.IsBlockedByAdminInstall(adminStore))
            {
                progress.Log("[X] 本机已存在管理员模式安装(系统服务), 用户模式安装被阻止。");
                progress.Log("    请以管理员模式运行本安装器升级, 或先用 uninstall.cmd 卸载。");
                progress.Status("[X] 已阻止: 本机已有管理员模式安装。");
                return StartResult.NotStarted;
            }

            string error;
            int rc = precheck.Check(destination, out error);
            string destPlan = InstallPlan.DecideAfterPrecheck(mode, elevated, rc);
            if (destPlan == InstallPlan.PlanInvalidDestination)
            {
                progress.Log("[X] 安装目录未通过校验: " + error);
                progress.Status("[X] 安装目录无效, 未开始安装。");
                return StartResult.NotStarted;
            }
            if (destPlan == InstallPlan.PlanIndeterminateElevation)
            {
                // e.g. an existing hardened machine Vault is unreadable while
                // unelevated: the elevated instance re-checks with full access
                // and install.cmd validates again before installing anything
                progress.Log("[i] 当前权限无法完成目录预检(如已加固的机器保管库), 将在提升后的安装器中重新校验。");
            }

            if (adminContinuation)
            {
                if (!elevated)
                {
                    progress.Log("[X] 提升后的安装器实例未持有管理员权限, 拒绝执行安装。");
                    progress.Status("[X] 权限不足, 未安装。");
                    return StartResult.NotStarted;
                }
                RunInstallWorker(SetupFlow.ModeAdmin, destination);
                return StartResult.InstallRunning;
            }

            // the user-mode block already stopped above, so Decide only picks
            // the elevation path here
            string plan = InstallPlan.Decide(mode, elevated, false);
            if (plan == InstallPlan.PlanRunasRestart)
                return RestartElevated(destination);
            RunInstallWorker(mode, destination);
            return StartResult.InstallRunning;
        }

        private StartResult RestartElevated(string destination)
        {
            progress.Log("[..] 管理员模式需要提权, 正在请求 UAC (仅提示一次)...");
            // the elevated continuation must be able to take the single-instance mutex
            if (singleInstance != null) singleInstance.Release();
            try
            {
                ProcessStartInfo psi = InstallLauncher.BuildRunasRestart(selfExePath, destination);
                launcher.StartElevatedRestart(psi);
            }
            catch (Win32Exception ex)
            {
                if (UacResult.IsCancelled(ex.NativeErrorCode))
                {
                    progress.Log("[X] 已取消管理员提权, 本次未安装任何内容(不会改报用户模式成功)。");
                    progress.Status("[X] 已取消提权。");
                }
                else
                {
                    progress.Log("[X] 提权失败 (错误 " + ex.NativeErrorCode + "), 本次未安装。");
                    progress.Status("[X] 提权失败。");
                }
                if (singleInstance != null) singleInstance.TryAcquire();
                return StartResult.NotStarted;
            }
            catch (Exception ex)
            {
                progress.Log("[X] 无法启动提升后的安装器: " + ex.GetType().Name);
                progress.Status("[X] 提权失败。");
                if (singleInstance != null) singleInstance.TryAcquire();
                return StartResult.NotStarted;
            }
            progress.Log("[OK] 已启动提升后的安装器, 请在新窗口中继续查看进度。");
            return StartResult.ElevationRestarted; // the caller closes the wizard
        }

        private void RunInstallWorker(string mode, string destination)
        {
            Thread worker = new Thread(new ParameterizedThreadStart(InstallWorker));
            worker.IsBackground = true;
            worker.Start(new object[] { mode, destination });
        }

        private void InstallWorker(object state)
        {
            object[] pair = (object[])state;
            string mode = (string)pair[0];
            string destination = (string)pair[1];
            List<string> runLines = new List<string>();
            try
            {
                string installCmd = site.InstallCmdPath;
                if (!site.InstallCmdExists())
                {
                    progress.Log("[X] 未找到安装脚本: " + installCmd);
                    progress.Status("[X] 未找到 install.cmd, 未安装。");
                    progress.Finished(false, 2);
                    return;
                }
                InstallLogTail tail = InstallLogTail.Begin(site.InstallLogPath);
                ProcessStartInfo psi = InstallLauncher.BuildInstallStart(mode, installCmd, destination);
                progress.Status("[..] 安装进行中... (关闭窗口不会终止安装)");
                using (IChildProcessHandle child = launcher.StartInstallChild(psi))
                {
                    while (!child.HasExited)
                    {
                        DrainTail(tail, false, runLines);
                        Thread.Sleep(pollMilliseconds);
                    }
                    DrainTail(tail, true, runLines);
                    int rc = child.ExitCode;
                    if (InstallLog.ParseSuccess(rc, runLines.ToArray()))
                    {
                        progress.Status("[OK] 安装完成 (退出码 0, 本次日志含 [RESULT] SUCCESS rc=0)。");
                        progress.Finished(true, rc);
                    }
                    else if (rc == 0)
                    {
                        progress.Log("[X] 退出码 0 但本次日志缺少 [RESULT] SUCCESS rc=0 (可能本机已存在管理员模式安装), 不计为成功。");
                        progress.Status("[X] 安装未执行成功。");
                        progress.Finished(false, rc);
                    }
                    else
                    {
                        progress.Log("[X] 安装未完成, 退出码 " + rc + "。批处理已按自身策略处理回滚, 安装器不做二次回滚或删除目录。");
                        progress.Status("[X] 安装未完成, 退出码 " + rc + "。");
                        progress.Finished(false, rc);
                    }
                }
            }
            catch (Exception ex)
            {
                progress.Log("[X] 安装器内部错误: " + ex.GetType().Name);
                progress.Status("[X] 安装器内部错误。");
                progress.Finished(false, -1);
            }
        }

        private void DrainTail(InstallLogTail tail, bool final, List<string> runLines)
        {
            string[] lines = final ? tail.ReadFinalLines() : tail.ReadNewLines();
            if (lines == null || lines.Length == 0) return;
            for (int i = 0; i < lines.Length; i++) runLines.Add(lines[i]);
            // the display copy is always the sanitized one
            string[] sanitized = InstallLog.SanitizeLines(lines);
            for (int i = 0; i < sanitized.Length; i++) progress.Log(sanitized[i]);
        }
    }

    /// <summary>The production process launcher over System.Diagnostics.Process.</summary>
    public sealed class RealProcessLauncher : IProcessLauncher
    {
        public IChildProcessHandle StartInstallChild(ProcessStartInfo psi)
        {
            return new RealChildProcess(Process.Start(psi));
        }

        public void StartElevatedRestart(ProcessStartInfo psi)
        {
            Process.Start(psi);
        }

        private sealed class RealChildProcess : IChildProcessHandle
        {
            private readonly Process process;
            public RealChildProcess(Process process) { this.process = process; }
            public bool HasExited { get { return process.HasExited; } }
            public int ExitCode { get { return process.ExitCode; } }
            // never called by the orchestrator; it exists so the interface can
            // prove that
            public void Kill() { process.Kill(); }
            public void Dispose() { process.Dispose(); }
        }
    }

    /// <summary>Production elevation source: the WindowsPrincipal check.</summary>
    public sealed class WindowsElevationSource : IElevationSource
    {
        public bool IsElevated()
        {
            return ElevationCheck.IsCurrentProcessElevated();
        }
    }

    /// <summary>
    /// Production install site: install.cmd beside the wizard, install log
    /// in %TEMP%.
    /// </summary>
    public sealed class DefaultInstallSite : IInstallSite
    {
        private readonly string installCmdPath;
        private readonly string logPath;

        public DefaultInstallSite(string applicationDirectory)
        {
            installCmdPath = Path.Combine(applicationDirectory, "install.cmd");
            logPath = Path.Combine(Path.GetTempPath(), "NetGuard_install.log");
        }

        public string InstallCmdPath { get { return installCmdPath; } }
        public bool InstallCmdExists() { return File.Exists(installCmdPath); }
        public string InstallLogPath { get { return logPath; } }
    }

    /// <summary>
    /// Production destination precheck: the shared DestValidator with the
    /// evidence roots install.cmd recomputes (no second implementation).
    /// </summary>
    public sealed class SharedDestinationPrecheck : IDestinationPrecheck
    {
        public int Check(string destination, out string error)
        {
            return SetupFlow.PrecheckDestination(destination, out error);
        }
    }

    /// <summary>
    /// The single-page wizard form. All install decisions run through the
    /// pure helpers and the install orchestrator above; the form only wires
    /// controls and marshals the sanitized output to the UI. It contains no
    /// second copy of install, validation or rollback logic, never kills the
    /// child and never rolls anything back.
    /// </summary>
    public sealed class WizardForm : Form
    {
        private readonly InstallOrchestrator orchestrator;
        private readonly bool adminContinuation;

        private RadioButton rbAdmin;
        private RadioButton rbUser;
        private TextBox txtDest;
        private Button btnBrowse;
        private Button btnDefault;
        private Label lblEvidence;
        private TextBox txtLog;
        private Button btnInstall;
        private Button btnClose;
        private Button btnOpenDir;
        private Label lblStatus;

        private bool installing;
        private System.Windows.Forms.Timer successCloseTimer;
        private int successCloseSeconds;

        public WizardForm(string continuationDestination, SingleInstanceGuard singleInstance)
            : this(continuationDestination, singleInstance, null)
        {
        }

        public WizardForm(string continuationDestination, SingleInstanceGuard singleInstance,
            IAdminInstallStore adminInstallStore)
        {
            this.adminContinuation = continuationDestination != null;
            // the whole install orchestration runs in the injectable
            // orchestrator (same flow and messages as before) so the tests
            // can observe the production call sequence
            this.orchestrator = new InstallOrchestrator(
                new RealProcessLauncher(),
                new WindowsElevationSource(),
                adminInstallStore == null ? new RegistryAdminInstallStore() : adminInstallStore,
                singleInstance,
                new DefaultInstallSite(Application.StartupPath),
                new WizardProgressSink(this),
                new SharedDestinationPrecheck(),
                Application.ExecutablePath,
                InstallOrchestrator.DefaultPollMilliseconds);
            BuildUi();
            if (adminContinuation)
            {
                rbAdmin.Checked = true;
                rbUser.Enabled = false;
                txtDest.Text = continuationDestination;
                UpdateEvidenceText();
                // the elevated continuation starts the install right away
                Shown += new EventHandler(delegate(object sender, EventArgs e) { StartInstall(); });
            }
            else
            {
                rbAdmin.Checked = true;
                txtDest.Text = SetupFlow.DefaultDestination(SetupFlow.ModeAdmin);
                UpdateEvidenceText();
            }
        }

        private string CurrentMode
        {
            get { return rbAdmin.Checked ? SetupFlow.ModeAdmin : SetupFlow.ModeUser; }
        }

        // ---- UI construction (single page, native controls) ----

        private void BuildUi()
        {
            Text = "NetGuard 水印客户端安装向导";
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            AutoScaleMode = AutoScaleMode.Font;
            ClientSize = new Size(648, 534);

            GroupBox grpMode = new GroupBox();
            grpMode.Text = "安装模式";
            grpMode.SetBounds(12, 10, 624, 74);
            rbAdmin = new RadioButton();
            rbAdmin.AutoSize = true;
            rbAdmin.Location = new Point(14, 22);
            rbAdmin.Text = "管理员安装(推荐): 注册系统服务, 对全部用户生效";
            rbUser = new RadioButton();
            rbUser.AutoSize = true;
            rbUser.Location = new Point(14, 46);
            rbUser.Text = "仅当前用户: 无需管理员权限, 当前用户登录时自动运行";
            grpMode.Controls.Add(rbAdmin);
            grpMode.Controls.Add(rbUser);
            Controls.Add(grpMode);

            Label lblDest = new Label();
            lblDest.AutoSize = true;
            lblDest.Location = new Point(12, 92);
            lblDest.Text = "安装目录:";
            txtDest = new TextBox();
            txtDest.SetBounds(12, 110, 470, 21);
            txtDest.ReadOnly = true;
            btnBrowse = new Button();
            btnBrowse.SetBounds(490, 108, 64, 25);
            btnBrowse.Text = "浏览...";
            btnDefault = new Button();
            btnDefault.SetBounds(560, 108, 76, 25);
            btnDefault.Text = "恢复默认";
            Controls.Add(lblDest);
            Controls.Add(txtDest);
            Controls.Add(btnBrowse);
            Controls.Add(btnDefault);

            GroupBox grpEvidence = new GroupBox();
            grpEvidence.Text = "证据位置(固定, 不随安装目录变化)";
            grpEvidence.SetBounds(12, 142, 624, 64);
            lblEvidence = new Label();
            lblEvidence.Location = new Point(12, 20);
            lblEvidence.Size = new Size(598, 36);
            lblEvidence.Text = "";
            grpEvidence.Controls.Add(lblEvidence);
            Controls.Add(grpEvidence);

            Label lblProgress = new Label();
            lblProgress.AutoSize = true;
            lblProgress.Location = new Point(12, 214);
            lblProgress.Text = "进度日志(脱敏显示, 不含设备密钥与环境转储):";
            txtLog = new TextBox();
            txtLog.SetBounds(12, 232, 624, 224);
            txtLog.Multiline = true;
            txtLog.ReadOnly = true;
            txtLog.ScrollBars = ScrollBars.Vertical;
            txtLog.WordWrap = false;
            Controls.Add(lblProgress);
            Controls.Add(txtLog);

            btnInstall = new Button();
            btnInstall.SetBounds(12, 466, 108, 30);
            btnInstall.Text = "安装";
            btnClose = new Button();
            btnClose.SetBounds(128, 466, 108, 30);
            btnClose.Text = "取消";
            btnOpenDir = new Button();
            btnOpenDir.SetBounds(244, 466, 140, 30);
            btnOpenDir.Text = "打开安装目录";
            btnOpenDir.Enabled = false;
            lblStatus = new Label();
            lblStatus.AutoSize = true;
            lblStatus.Location = new Point(12, 506);
            lblStatus.Text = "";
            Controls.Add(btnInstall);
            Controls.Add(btnClose);
            Controls.Add(btnOpenDir);
            Controls.Add(lblStatus);

            rbAdmin.CheckedChanged += new EventHandler(ModeChanged);
            btnBrowse.Click += new EventHandler(BrowseClick);
            btnDefault.Click += new EventHandler(RestoreDefaultClick);
            btnInstall.Click += new EventHandler(InstallClick);
            btnClose.Click += new EventHandler(CloseClick);
            btnOpenDir.Click += new EventHandler(OpenDirClick);
            FormClosing += new FormClosingEventHandler(WizardFormFormClosing);
            AcceptButton = btnInstall;
        }

        // ---- control events ----

        private void ModeChanged(object sender, EventArgs e)
        {
            if (installing || adminContinuation) return;
            txtDest.Text = SetupFlow.DefaultDestination(CurrentMode);
            UpdateEvidenceText();
        }

        private void UpdateEvidenceText()
        {
            lblEvidence.Text = SetupFlow.EvidenceExplanation(CurrentMode);
        }

        private void RestoreDefaultClick(object sender, EventArgs e)
        {
            txtDest.Text = SetupFlow.DefaultDestination(CurrentMode);
        }

        private void BrowseClick(object sender, EventArgs e)
        {
            using (FolderBrowserDialog dialog = new FolderBrowserDialog())
            {
                dialog.Description = "选择 NetGuard 水印客户端安装目录";
                dialog.ShowNewFolderButton = true;
                string current = txtDest.Text.Trim();
                if (current.Length >= 3)
                {
                    try { dialog.SelectedPath = current; }
                    catch { }
                }
                if (dialog.ShowDialog(this) == DialogResult.OK)
                {
                    // never install into the bare selection: the destination always
                    // lands inside a dedicated NetGuardWatermark folder under it (a
                    // bare drive root is rejected by the shared validator, and a
                    // plain folder would scatter the install into existing content)
                    txtDest.Text = SetupFlow.AppendDefaultFolder(dialog.SelectedPath);
                }
            }
        }

        private void InstallClick(object sender, EventArgs e)
        {
            StartInstall();
        }

        private void CloseClick(object sender, EventArgs e)
        {
            Close();
        }

        private void OpenDirClick(object sender, EventArgs e)
        {
            try
            {
                Process.Start(new ProcessStartInfo("explorer.exe", "\"" + txtDest.Text.Trim() + "\""));
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "无法打开安装目录: " + ex.GetType().Name, "NetGuard 安装器",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void WizardFormFormClosing(object sender, FormClosingEventArgs e)
        {
            StopSuccessCloseTimer();
            if (!installing) return;
            DialogResult result = MessageBox.Show(this,
                "安装仍在后台进行。关闭窗口不会终止安装进程, 也不会触发回滚; 确定关闭?",
                "NetGuard 安装器", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (result == DialogResult.No)
            {
                e.Cancel = true;
                return;
            }
            // the child install.cmd keeps running on its own: the worker is a
            // background thread, the wizard never kills the child and never
            // rolls anything back a second time
        }

        // ---- install orchestration (delegated to InstallOrchestrator) ----

        private void StartInstall()
        {
            if (installing) return; // no repeated launch while an install runs
            string destination = txtDest.Text.Trim();
            string mode = adminContinuation ? SetupFlow.ModeAdmin : CurrentMode;
            StartResult result = orchestrator.StartInstall(mode, destination, adminContinuation);
            if (result == StartResult.InstallRunning)
                SetInstalling(true);
            else if (result == StartResult.ElevationRestarted)
                Close(); // the elevated instance carries the install from here
        }

        // ---- orchestrator -> UI marshalling ----

        private void SetStatus(string text)
        {
            lblStatus.Text = text;
        }

        private void RunOnUi(MethodInvoker action)
        {
            try
            {
                if (IsDisposed || !IsHandleCreated) return;
                BeginInvoke(action);
            }
            catch
            {
            }
        }

        /// <summary>
        /// The form's IInstallProgress sink: the wizard's own messages run
        /// inline on the UI thread, worker-thread messages are marshalled
        /// through the message loop.
        /// </summary>
        private sealed class WizardProgressSink : IInstallProgress
        {
            private readonly WizardForm form;

            public WizardProgressSink(WizardForm form)
            {
                this.form = form;
            }

            public void Log(string line)
            {
                if (form.InvokeRequired) form.RunOnUi(delegate { form.AppendLogLine(line); });
                else form.AppendLogLine(line);
            }

            public void Status(string text)
            {
                if (form.InvokeRequired) form.RunOnUi(delegate { form.SetStatus(text); });
                else form.SetStatus(text);
            }

            public void Finished(bool success, int exitCode)
            {
                form.RunOnUi(delegate { form.InstallFinished(success); });
            }
        }

        // ---- UI state ----

        private void InstallFinished(bool success)
        {
            installing = false;
            rbAdmin.Enabled = true;
            rbUser.Enabled = !adminContinuation;
            btnBrowse.Enabled = true;
            btnDefault.Enabled = true;
            btnInstall.Enabled = !success;
            btnOpenDir.Enabled = success;
            if (success) StartSuccessCloseCountdown();
        }

        private void StartSuccessCloseCountdown()
        {
            if (successCloseTimer != null) return;
            btnInstall.Enabled = false;
            successCloseSeconds = 5;
            SetStatus("安装完成,{n} 秒后自动关闭".Replace("{n}", successCloseSeconds.ToString()));
            successCloseTimer = new System.Windows.Forms.Timer();
            successCloseTimer.Interval = 1000;
            successCloseTimer.Tick += new EventHandler(SuccessCloseTimerTick);
            successCloseTimer.Start();
        }

        private void SuccessCloseTimerTick(object sender, EventArgs e)
        {
            successCloseSeconds--;
            SetStatus("安装完成,{n} 秒后自动关闭".Replace("{n}", successCloseSeconds.ToString()));
            if (successCloseSeconds <= 0)
            {
                StopSuccessCloseTimer();
                Close(); // auto-close only after the real successful install
            }
        }

        private void StopSuccessCloseTimer()
        {
            if (successCloseTimer == null) return;
            successCloseTimer.Stop();
            successCloseTimer.Dispose();
            successCloseTimer = null;
        }

        private void SetInstalling(bool value)
        {
            installing = value;
            rbAdmin.Enabled = !value;
            rbUser.Enabled = !value && !adminContinuation;
            btnBrowse.Enabled = !value;
            btnDefault.Enabled = !value;
            btnInstall.Enabled = !value;
            if (value) btnOpenDir.Enabled = false;
        }

        private void AppendLogLine(string line)
        {
            AppendLogLines(new string[] { line });
        }

        private void AppendLogLines(string[] lines)
        {
            for (int i = 0; i < lines.Length; i++)
            {
                txtLog.AppendText(lines[i]);
                txtLog.AppendText("\r\n");
            }
            txtLog.SelectionStart = txtLog.Text.Length;
            txtLog.ScrollToCaret();
        }
    }
}
