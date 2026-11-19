using System;
using System.Runtime.InteropServices;

namespace NetGuard.Kylin
{
    /// <summary>Static capability truth for the native, headless Kylin client.</summary>
    public sealed class KylinCapabilities
    {
        private KylinCapabilities(string os, string architecture, string displayServer,
            bool supported, bool degraded, string reason)
        {
            OS = os;
            Arch = architecture;
            DisplayServer = displayServer;
            Supported = supported;
            Degraded = degraded;
            Reason = reason;
        }

        public string OS { get; private set; }
        public string Arch { get; private set; }
        public string DisplayServer { get; private set; }
        public bool Supported { get; private set; }
        public bool Degraded { get; private set; }
        public string Reason { get; private set; }

        /// <summary>Windows SetDisplayAffinity/WDA has no Linux equivalent in this phase.</summary>
        public bool WdaEffective { get { return false; } }

        public static KylinCapabilities Probe()
        {
            string os;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) os = "linux";
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) os = "windows";
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) os = "macos";
            else os = RuntimeInformation.OSDescription;

            string display = Environment.GetEnvironmentVariable("XDG_SESSION_TYPE");
            if (string.IsNullOrWhiteSpace(display))
            {
                if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY")))
                    display = "wayland";
                else if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("DISPLAY")))
                    display = "x11";
            }
            return Probe(os, RuntimeInformation.OSArchitecture.ToString(), display);
        }

        /// <summary>
        /// Probes an explicit OS/architecture/display tuple. LoongArch and MIPS are
        /// rejected; Wayland and an unknown display server remain explicitly degraded.
        /// </summary>
        public static KylinCapabilities Probe(string os, string architecture, string displayServer)
        {
            string normalizedOs = string.IsNullOrWhiteSpace(os) ? "unknown" : os.Trim().ToLowerInvariant();
            string normalizedArch = string.IsNullOrWhiteSpace(architecture)
                ? "unknown" : architecture.Trim().ToLowerInvariant().Replace('_', '-');
            string normalizedDisplay = string.IsNullOrWhiteSpace(displayServer)
                ? "unknown" : displayServer.Trim().ToLowerInvariant();
            if (normalizedDisplay.IndexOf("wayland", StringComparison.Ordinal) >= 0)
                normalizedDisplay = "wayland";

            bool supportedOs = normalizedOs == "linux" || normalizedOs.IndexOf("kylin", StringComparison.Ordinal) >= 0;
            bool rejectedArch = normalizedArch.IndexOf("loongarch", StringComparison.Ordinal) >= 0
                || normalizedArch.IndexOf("mips", StringComparison.Ordinal) >= 0;
            bool supportedArch = !rejectedArch && (normalizedArch == "arm64" || normalizedArch == "x64"
                || normalizedArch.EndsWith("-arm64", StringComparison.Ordinal)
                || normalizedArch.EndsWith("-x64", StringComparison.Ordinal));
            bool x11 = normalizedDisplay == "x11";
            bool supported = supportedOs && supportedArch;
            bool degraded = !supported || !x11;

            string reason = "";
            if (!supportedOs) reason = "unsupported-os";
            else if (rejectedArch || !supportedArch) reason = "unsupported-architecture";
            else if (normalizedDisplay == "wayland") reason = "wayland-degraded";
            else if (!x11) reason = "display-server-degraded";

            return new KylinCapabilities(normalizedOs, normalizedArch, normalizedDisplay,
                supported, degraded, reason);
        }
    }
}
