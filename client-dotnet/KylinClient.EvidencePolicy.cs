using System;
using System.Collections.Generic;
using System.Globalization;

namespace NetGuard.Kylin
{
    /// <summary>Windows-compatible evidence settings resolved from one Watch policy snapshot.</summary>
    public sealed class KylinEvidencePolicy
    {
        public string ScreenshotPolicy = "audit";
        public bool VaultOn = true;
        public int VaultMaxMb = 512;
        public int VaultDays = 90;
        public bool ForensicFetchOn = true;
        public bool AutoSyncOn = false;

        public static KylinEvidencePolicy FromKv(IDictionary<string, string> kv)
        {
            KylinEvidencePolicy policy = new KylinEvidencePolicy();
            if (kv == null) return policy;

            string value;
            bool explicitShot = false;
            if (kv.TryGetValue("screenshot_policy", out value) && !string.IsNullOrEmpty(value))
            {
                string shot = value.ToLowerInvariant();
                if (shot == "block" || shot == "audit" || shot == "watermark" || shot == "allow")
                {
                    policy.ScreenshotPolicy = shot;
                    explicitShot = true;
                }
            }
            if (!explicitShot && kv.TryGetValue("anti_capture", out value))
            {
                policy.ScreenshotPolicy = value == "1"
                    || string.Equals(value, "true", StringComparison.OrdinalIgnoreCase)
                    ? "block" : "audit";
            }

            if (kv.TryGetValue("shot_vault", out value))
            {
                policy.VaultOn = !(IsOff(value, true));
            }
            if (kv.TryGetValue("shot_vault_max_mb", out value))
            {
                int mb;
                if (int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out mb)
                    && mb >= 50 && mb <= 10240) policy.VaultMaxMb = mb;
            }
            if (kv.TryGetValue("shot_vault_days", out value))
            {
                int days;
                if (int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out days)
                    && days >= 0 && days <= 3650) policy.VaultDays = days;
            }
            if (kv.TryGetValue("forensic_fetch", out value))
            {
                policy.ForensicFetchOn = !(IsOff(value, false));
            }
            if (kv.TryGetValue("shot_auto_sync", out value))
            {
                policy.AutoSyncOn = string.Equals(value, "on", StringComparison.OrdinalIgnoreCase)
                    || value == "1" || string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
            }
            return policy;
        }

        public static KylinEvidencePolicy SafeBaselineForced()
        {
            KylinEvidencePolicy policy = new KylinEvidencePolicy();
            policy.ScreenshotPolicy = "block";
            policy.VaultOn = true;
            policy.VaultMaxMb = 512;
            policy.VaultDays = 90;
            return policy;
        }

        private static bool IsOff(string value, bool includeNo)
        {
            return string.Equals(value, "off", StringComparison.OrdinalIgnoreCase)
                || value == "0"
                || string.Equals(value, "false", StringComparison.OrdinalIgnoreCase)
                || (includeNo && string.Equals(value, "no", StringComparison.OrdinalIgnoreCase));
        }
    }
}
