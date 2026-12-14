// ============================================================================
// NetGuard Watch v1 signed local policy cache (WatermarkClient.PolicyCacheV1.cs)
// Task 8 of the realtime policy watch plan: the signed HKLM wire schema, the
// fixed SafeBaseline, the client-side anti-rollback, cacheSeq, and the local
// change hint event. Task 13 adds the full-bundle consumer gate
// (WatchV1BundleMode / WatchV1BundleGate), the per-install capability markers
// (WatchV1ConsumerCapability) and the consumer-side HKLM store
// (WatchV1RegistryPolicyCacheStore, moved here from WatermarkService.cs so
// Guard/Overlay compile it without WatermarkService.cs).
//
//   WatchV1CacheState          ready | identity-pending | revoked.
//   WatchV1CacheWriteResult    Written (the wire changed: cacheSeq+1, event
//                              set+reset) | Unchanged (a true duplicate: no
//                              write, no cacheSeq, no event - 204 and repeated
//                              writes land here) | Rejected (invalid input or
//                              anti-rollback refusal; HKLM never changes).
//   WatchV1CacheSnapshot       one VERIFIED cache read: state, tuple, identity
//                              hash/generation, cacheSeq, high-water, source
//                              and the business KV.
//   IWatchV1PolicyCacheStore   persistence for the ONE signed wire value
//                              (HKLM\SOFTWARE\NetGuard\PolicyCache in the
//                              service; file-backed fixtures in the tests).
//                              Load/Save must stay ONE atomic single-value
//                              read/write so a crash can never tear the wire.
//   WatchV1PolicyCacheIdentity canonical identity hash (SHA-256) over the
//                              normalized device/hostname/user/session/logon
//                              and the remote endpoint IP - spec 8.3
//                              watch_identity_hash.
//   WatchV1SafeBaseline        the fixed, complete, legacy-readable SafeBaseline
//                              KV: watermark forced on, screenshot block, shot
//                              vault on, the rest fixed safe defaults,
//                              policy_id=pol-local-safe-baseline,
//                              policy_rev=0, policy_hash empty. identity-pending
//                              and revoked write EXACTLY this KV so old
//                              Guard/Overlay - even ignoring every watch_ line
//                              - apply the safe baseline and never inherit the
//                              previous user's content.
//   WatchV1CacheWriter         WriteReady/WriteIdentityPending/WriteRevoked
//                              with the spec 5.5 client-side anti-rollback:
//                              higher rev accepted after the caller's
//                              signature/correlation/schema/identity/hash
//                              checks; equal rev idempotent ONLY for the
//                              identical ready tuple+identity (never from
//                              identity-pending, never a different tuple);
//                              lower rev rejected without touching HKLM; the
//                              first v1 write over a legacy or unverifiable
//                              cache rebaselines (the legacy rev/FNV never
//                              enter the comparison). A stale identity
//                              generation can never regress the fence.
//   WatchV1CacheReader         ReadVerified: verify the local HMAC, then parse
//                              the fixed metadata. ANY deviation (missing or
//                              tampered wire, CRLF, wrong hmac shape, bad
//                              metadata, inconsistent state) fails closed to
//                              null - the consumer then applies the same
//                              fixed SafeBaseline.
//   WatchV1PolicyEvent         the Global\NetGuardPolicyCacheChanged hint
//                              event. The SYSTEM service creates it with a
//                              restricted DACL (SYSTEM/Administrators may
//                              set/reset; interactive users only wait and
//                              read, no modify right); consumers only OPEN
//                              it wait-only, wait, re-read, re-verify and
//                              compare cacheSeq, and never reset. The event
//                              is a HINT only: a consumer that misses the
//                              set/reset window is covered by the fixed
//                              2-second local poll - never by a network
//                              request.
//
// The LOCAL HMAC key is a constructor argument: the service derives it from
// the build-baked uninstall key hash with the SAME legacy derivation every
// old Guard/Overlay verifier uses (see WatermarkService.cs
// WatchV1ServicePolicyCache.LocalPolicyHmacKey), so old consumers keep
// verifying the new wires. The NETWORK device secret in
// HKLM\SOFTWARE\NetGuard\WatchV1Credentials is a DIFFERENT key/domain and is
// never read for the local cache (spec 11.4).
//
// Wire schema (spec 8.3): the single HKLM value holds the full UTF-8 text
// with FIXED LF line endings; the first twelve lines are the fixed metadata,
// then the business KV block, and the LAST line is
// "#hmac=<64 lowercase hex>" covering ALL preceding bytes:
//
//   watch_version=1
//   watch_state=ready|identity-pending|revoked
//   watch_policy_id=<policy id>            (empty only for the legacy mark)
//   watch_effective_rev=<rev>               (0 for pending/revoked/legacy)
//   watch_effective_hash=sha256:<64 hex>    (empty for pending/revoked/legacy)
//   watch_identity_hash=<64 hex>
//   watch_identity_generation=<generation>
//   watch_username=<normalized username>   (Task 14: HMAC-covered plaintext,
//                                           fixed between identity_generation
//                                           and cache_seq, all three states)
//   watch_session_id=<session id>          (Task 14: HMAC-covered plaintext)
//   watch_cache_seq=<monotonic 64-bit seq>  (204/duplicates never bump it)
//   watch_high_water_rev=<rev>             (kept across identity-pending)
//   watch_source=watch|version-poll|rebind|legacy|safe-baseline
//   <business KV lines>
//   #hmac=<64 lowercase hex>
//
// The plaintext identity pair is the Task 14 bundle-consumer protocol 2 wire
// (spec 8.3): consumers compare it against the LOCAL normalized
// Environment.UserName + session id and apply the SAME fixed SafeBaseline on
// any mismatch, so the Service being down can never let session B consume
// user A's ready KV. OLD Guard/Overlay line parsers ignore every watch_ line
// (Task 13 compatibility); the strict Task 13 reader (protocol 1, without the
// two fields) REJECTS this wire and stays Legacy - which is exactly why
// WatchV1ConsumerCapability.BundleProtocol is 2 and the Service bundle gate
// requires BOTH protocol-2 markers before any v1 wire is ever written.
//
// Compiled into WatermarkService.exe, WatermarkGuard.exe, WatermarkOverlay.exe
// and the Watch v1 client/guard test exes
// (.NET 3.5 / C# 3: no Task/async/await, no System.Text.Json, no HttpClient,
// no RegistryView, no post-3.5 APIs; System/System.Core only). The real HKLM
// ACL and the real SYSTEM/normal-user event DACL behaviour are verified
// on-site in Task 15; these tests cover the wire, anti-rollback, SafeBaseline
// and event semantics with controlled stores.
// ============================================================================

using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

public enum WatchV1CacheState
{
    Ready = 0,
    IdentityPending = 1,
    Revoked = 2
}

public enum WatchV1CacheWriteResult
{
    Written = 0,
    Unchanged = 1,
    Rejected = 2
}

/// <summary>
/// One VERIFIED read of the signed local policy cache. Kv is the business KV
/// block with LF line endings (no metadata, no hmac line) - exactly what the
/// old Guard/Overlay line parsers consume.
/// </summary>
public sealed class WatchV1CacheSnapshot
{
    public WatchV1CacheSnapshot()
    {
        PolicyId = "";
        EffectiveHash = "";
        IdentityHash = "";
        Source = "";
        Kv = "";
    }

    public WatchV1CacheState State { get; set; }
    public string PolicyId { get; set; }
    public long EffectiveRev { get; set; }
    public string EffectiveHash { get; set; }
    public string IdentityHash { get; set; }
    public long IdentityGeneration { get; set; }
    /// <summary>Task 14 (spec 8.3): the HMAC-covered plaintext watch_username of the wire.</summary>
    public string Username { get; set; }
    /// <summary>Task 14 (spec 8.3): the HMAC-covered plaintext watch_session_id of the wire.</summary>
    public long SessionId { get; set; }
    public long CacheSeq { get; set; }
    public long HighWaterRev { get; set; }
    public string Source { get; set; }
    public string Kv { get; set; }
}

/// <summary>
/// Persistence for the ONE signed wire value. Implementations must keep
/// Load/Save as ONE atomic single-value read/write (the registry store uses
/// a single REG_SZ value; a crash can never tear the wire) and must store the
/// text losslessly (the wire is LF-only UTF-8 text with no BOM).
/// </summary>
public interface IWatchV1PolicyCacheStore
{
    /// <summary>The raw signed wire text, or null when no cache exists.</summary>
    string Load();

    /// <summary>ONE atomic single-value write of the whole signed wire.</summary>
    void Save(string wire);
}

/// <summary>
/// The fixed, complete, legacy-readable SafeBaseline (spec 8.3).
/// identity-pending and revoked write EXACTLY this KV, so a previous user's
/// content can never leak: EVERY KV field the old Guard/Overlay line parsers
/// consume is replaced by a fixed safe default (watermark forced on,
/// screenshot block, shot vault on). The badge corner is reset to the server's
/// own proportional defaults (badge_pos_x=1000, badge_pos_y=0 - expressible
/// in the legacy 0..1000 range), and emp_id is reset to the empty string.
/// No old-consumer merge semantic can retain any previous-user value.
/// </summary>
public static class WatchV1SafeBaseline
{
    public const string PolicyId = "pol-local-safe-baseline";

    /// <summary>The fixed SafeBaseline KV (LF line endings, trailing LF).</summary>
    public const string KvText =
        "watermark_enabled=1\n" +
        "screenshot_policy=block\n" +
        "anti_capture=1\n" +
        "shot_vault=on\n" +
        "shot_vault_max_mb=512\n" +
        "shot_vault_days=90\n" +
        "template={username} | {dept} | {ip} | {time}\n" +
        "dept=\u6838\u5fc3\u4e1a\u52a1\u7814\u53d1\u90e8\n" +
        "time_format=yyyy-MM-dd HH:mm\n" +
        "line_spacing=1.45\n" +
        "opacity=22\n" +
        "font_size=13\n" +
        "font_family=Microsoft YaHei\n" +
        "is_bold=0\n" +
        "color_rgb=120,120,120\n" +
        "spacing_x=380\n" +
        "spacing_y=240\n" +
        "angle=-22\n" +
        "tile_offset_x=-100\n" +
        "tile_offset_y=40\n" +
        "adaptive_strength=80\n" +
        // Task 4: 上一用户的 adaptive_scope=global / adaptive_perf=fast 等档位同样必须被
        // 固定基线重置 (增量行解析器缺键即保留旧值, 这里显式重置为默认 local/smart)。
        "adaptive_scope=local\n" +
        "adaptive_perf=smart\n" +
        // 办公优先水印 Task 1: 上一用户的 smart 采样间隔同样必须被固定基线重置为默认
        // 6000ms —— 增量行解析器缺键即保留旧值, 这里显式重置; 旧二进制忽略该新键。
        "adaptive_interval_ms=6000\n" +
        // 空值=不迁移：身份基线绝不把上一用户/上一服务器的迁移地址清成意外跳转。
        "server_endpoint=\n" +
        "adaptive_color=1\n" +
        "watermark_refresh_ms=1000\n" +
        "wm_outline=0\n" +
        "wm_outline_width=0\n" +
        "wm_outline_alpha=0\n" +
        "wm_outline_color_rgb=\n" +
        "badge_enabled=1\n" +
        "badge_per_monitor=1\n" +
        "badge_hover_action=hide\n" +
        "badge_hide_on_hover=1\n" +
        "badge_text=\u6cc4\u9732\u5fc5\u7a76\uff0c\u62cd\u7167\u7559\u75d5\n" +
        "badge_font_size=17\n" +
        "badge_color=178,34,34\n" +
        "badge_margin_right=40\n" +
        "badge_margin_top=14\n" +
        "badge_pos_x=1000\n" +
        "badge_pos_y=0\n" +
        "badge_bg_alpha=80\n" +
        "badge_text_alpha=235\n" +
        "badge_bg_color=\n" +
        "emp_id=\n" +
        "policy_id=" + PolicyId + "\n" +
        "policy_rev=0\n" +
        "policy_hash=\n";
}

/// <summary>
/// The LAST VERIFIED Watch-v1 visual style, scoped to ONE normalized user and
/// ONE current server endpoint. Only the fixed SafeBaseline is composed with
/// this separate layer; a real ready/legacy/heartbeat policy always wins. The
/// snapshot value is a single atomic REG_SZ under the existing HKLM NetGuard
/// key. No identity, security, status, endpoint or policy KV line is re-emitted.
/// </summary>
public static class WatchV1StyleSnapshot
{
    public const string RegistryValueName = "PolicyStyle";
    internal static Func<string> RawSnapshotReaderOverride = null;
    internal static Action<string> RawSnapshotWriterOverride = null;

    private const string HmacDomain = "|NetGuardPolicyStyle|v1";
    private static readonly object WriteGate = new object();

    // FINAL adversarial-review whitelist. Everything else, including all other
    // badge_*, every adaptive_* and watermark_refresh_ms, is excluded.
    private static readonly string[] Keys = new string[]
    {
        "opacity", "font_size", "badge_font_size", "is_bold", "color_rgb",
        "spacing_x", "spacing_y", "angle", "line_spacing", "tile_offset_x",
        "tile_offset_y", "wm_outline", "wm_outline_width", "wm_outline_alpha",
        "wm_outline_color_rgb"
    };

    private sealed class ParsedStyle
    {
        internal string Identity;
        internal long Rev;
        internal string Hash;
        internal long HighWater;
        internal string Endpoint;
        internal string Lines;
    }

    public static string Build(string verifiedKv, string username, long effectiveRev,
        string effectiveHash, long highWaterRev, string endpoint)
    {
        string identity = WatchV1ConsumerIdentity.NormalizeUsername(username);
        string canonicalEndpoint = NormalizeEndpoint(endpoint);
        if (identity.Length == 0 || effectiveRev < 1 || highWaterRev < effectiveRev
            || !WatchV1PolicyCacheWire.IsSha256Hash(effectiveHash) || canonicalEndpoint.Length == 0
            || string.IsNullOrEmpty(verifiedKv)) return "";

        string[] values = new string[Keys.Length];
        string normalized = verifiedKv.Replace("\r\n", "\n");
        string[] lines = normalized.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length < 3 || line.StartsWith("#", StringComparison.Ordinal)
                || line.StartsWith(";", StringComparison.Ordinal)) continue;
            int equals = line.IndexOf('=');
            if (equals <= 0) continue;
            string key = line.Substring(0, equals).Trim().ToLowerInvariant();
            int index = KeyIndex(key);
            if (index < 0) continue;                         // Build drops every non-whitelist line.
            string value = line.Substring(equals + 1).Trim();
            values[index] = CanonicalValue(index, value);    // Last occurrence wins; invalid last drops it.
        }

        StringBuilder body = new StringBuilder(256);
        body.Append("style_version=1\n");
        body.Append("style_identity=").Append(identity).Append('\n');
        body.Append("style_rev=").Append(effectiveRev.ToString(CultureInfo.InvariantCulture)).Append('\n');
        body.Append("style_hash=").Append(effectiveHash).Append('\n');
        body.Append("style_high_water=").Append(highWaterRev.ToString(CultureInfo.InvariantCulture)).Append('\n');
        body.Append("style_endpoint=").Append(canonicalEndpoint).Append('\n');
        int count = 0;
        for (int i = 0; i < Keys.Length; i++)
        {
            if (values[i] == null) continue;
            body.Append(Keys[i]).Append('=').Append(values[i]).Append('\n');
            count++;
        }
        if (count == 0) return "";                           // Never replace a good snapshot with metadata only.
        string text = body.ToString();
        return text + WatchV1PolicyCacheWire.HmacLinePrefix + WatchV1PolicyCacheWire.HmacHex(StyleHmacKey(), text);
    }

    public static string ReadVerifiedStyleLines(string currentEndpoint)
    {
        return ReadVerifiedStyleLines(ReadRawSnapshot, currentEndpoint);
    }

    public static string ReadVerifiedStyleLines(Func<string> rawReader, string currentEndpoint)
    {
        try
        {
            string raw = rawReader == null ? "" : rawReader();
            ParsedStyle parsed;
            if (!TryParse(raw, out parsed)) return "";
            if (!IdentityAndEndpointMatch(parsed, currentEndpoint)) return "";
            return parsed.Lines;
        }
        catch { return ""; }
    }

    public static bool WriteVerifiedStyle(string verifiedKv, string username, long effectiveRev,
        string effectiveHash, long highWaterRev, string endpoint)
    {
        string candidate = Build(verifiedKv, username, effectiveRev, effectiveHash, highWaterRev, endpoint);
        if (candidate.Length == 0) return false;
        ParsedStyle next;
        if (!TryParse(candidate, out next)) return false;
        lock (WriteGate)
        {
            string currentRaw = ReadRawSnapshot();
            ParsedStyle current;
            if (!string.IsNullOrEmpty(currentRaw) && TryParse(currentRaw, out current)
                && string.Equals(current.Identity, next.Identity, StringComparison.Ordinal)
                && string.Equals(current.Endpoint, next.Endpoint, StringComparison.Ordinal))
            {
                if (next.Rev < current.Rev || next.HighWater < current.HighWater) return false;
                if (next.Rev == current.Rev && !string.Equals(next.Hash, current.Hash, StringComparison.Ordinal)) return false;
                if (string.Equals(currentRaw, candidate, StringComparison.Ordinal)) return true;
            }
            WriteRawSnapshot(candidate);                     // ONE atomic REG_SZ replacement; repair/dedupe against PolicyStyle itself.
            return true;
        }
    }

    public static bool ClearVerifiedStyle()
    {
        lock (WriteGate)
        {
            if (string.IsNullOrEmpty(ReadRawSnapshot())) return true;
            WriteRawSnapshot(null);                          // null is the isolated-store/registry delete sentinel.
            return true;
        }
    }

    public static string ComposeIfBaseline(string kv, string currentEndpoint)
    {
        if (!IsExactBaseline(kv)) return kv;
        string style = ReadVerifiedStyleLines(currentEndpoint);
        if (style.Length == 0) return kv;
        return WatchV1SafeBaseline.KvText + style;
    }

    public static string ComposeIfBaseline(string kv, string rawSnapshot, string currentEndpoint)
    {
        if (!IsExactBaseline(kv)) return kv;
        ParsedStyle parsed;
        if (!TryParse(rawSnapshot, out parsed) || !IdentityAndEndpointMatch(parsed, currentEndpoint)) return kv;
        return WatchV1SafeBaseline.KvText + parsed.Lines;
    }

    private static bool IsExactBaseline(string kv)
    {
        if (kv == null) return false;
        string normalized = kv.Replace("\r\n", "\n");
        if (normalized.IndexOf('\r') >= 0) return false;
        if (string.Equals(normalized, WatchV1SafeBaseline.KvText, StringComparison.Ordinal)) return true;
        int hmac = normalized.LastIndexOf(WatchV1PolicyCacheWire.HmacLinePrefix, StringComparison.Ordinal);
        return hmac > 0 && normalized.Substring(0, hmac) == WatchV1SafeBaseline.KvText
            && normalized.IndexOf(WatchV1PolicyCacheWire.HmacLinePrefix, StringComparison.Ordinal) == hmac
            && normalized[normalized.Length - 1] != '\n';
    }

    private static bool IdentityAndEndpointMatch(ParsedStyle parsed, string currentEndpoint)
    {
        string currentIdentity = WatchV1ConsumerIdentity.CurrentUsername();
        string canonicalEndpoint = NormalizeEndpoint(currentEndpoint);
        return currentIdentity.Length > 0
            && string.Equals(parsed.Identity, currentIdentity, StringComparison.Ordinal)
            && canonicalEndpoint.Length > 0
            && string.Equals(parsed.Endpoint, canonicalEndpoint, StringComparison.Ordinal);
    }

    private static bool TryParse(string raw, out ParsedStyle parsed)
    {
        parsed = null;
        if (string.IsNullOrEmpty(raw) || raw.IndexOf('\r') >= 0) return false;
        int index = raw.LastIndexOf(WatchV1PolicyCacheWire.HmacLinePrefix, StringComparison.Ordinal);
        if (index <= 0 || raw.IndexOf(WatchV1PolicyCacheWire.HmacLinePrefix, StringComparison.Ordinal) != index
            || raw[raw.Length - 1] == '\n' || raw[index - 1] != '\n') return false;
        string mac = raw.Substring(index + WatchV1PolicyCacheWire.HmacLinePrefix.Length);
        if (!WatchV1PolicyCacheWire.IsLowerHex64(mac)) return false;
        string body = raw.Substring(0, index);
        if (body.Length == 0 || body[body.Length - 1] != '\n'
            || !string.Equals(WatchV1PolicyCacheWire.HmacHex(StyleHmacKey(), body), mac, StringComparison.Ordinal)) return false;
        string[] lines = body.Split('\n');
        if (lines.Length < 8) return false;                  // six metadata + >=1 style + trailing empty
        if (lines[0] != "style_version=1") return false;
        const string identityPrefix = "style_identity=";
        if (!lines[1].StartsWith(identityPrefix, StringComparison.Ordinal)) return false;
        string identity = lines[1].Substring(identityPrefix.Length);
        if (identity.Length == 0 || WatchV1ConsumerIdentity.NormalizeUsername(identity) != identity) return false;
        long rev;
        if (!TryMetadataDecimal(lines[2], "style_rev=", 1, out rev)) return false;
        const string hashPrefix = "style_hash=";
        if (!lines[3].StartsWith(hashPrefix, StringComparison.Ordinal)
            || !WatchV1PolicyCacheWire.IsSha256Hash(lines[3].Substring(hashPrefix.Length))) return false;
        long highWater;
        if (!TryMetadataDecimal(lines[4], "style_high_water=", 1, out highWater) || highWater < rev) return false;
        const string endpointPrefix = "style_endpoint=";
        if (!lines[5].StartsWith(endpointPrefix, StringComparison.Ordinal)) return false;
        string endpoint = lines[5].Substring(endpointPrefix.Length);
        if (endpoint.Length == 0 || NormalizeEndpoint(endpoint) != endpoint) return false;

        string[] values = new string[Keys.Length];
        bool[] seen = new bool[Keys.Length];
        int count = 0;
        for (int i = 6; i < lines.Length - 1; i++)
        {
            string line = lines[i];
            if (line.Length < 3 || line.StartsWith("watch_", StringComparison.Ordinal)) return false;
            int equals = line.IndexOf('=');
            if (equals <= 0 || equals != line.LastIndexOf('=')) return false;
            string key = line.Substring(0, equals);
            int keyIndex = KeyIndex(key);                    // exact lowercase: uppercase/unknown keys fail closed
            if (keyIndex < 0 || seen[keyIndex]) return false;
            string value = line.Substring(equals + 1);
            if (value.Length == 0) return false;
            string canonical = CanonicalValue(keyIndex, value);
            if (canonical == null) return false;
            seen[keyIndex] = true;
            values[keyIndex] = canonical;
            count++;
        }
        if (count == 0) return false;
        StringBuilder style = new StringBuilder(128);
        for (int i = 0; i < Keys.Length; i++)
            if (values[i] != null) style.Append(Keys[i]).Append('=').Append(values[i]).Append('\n');
        parsed = new ParsedStyle();
        parsed.Identity = identity;
        parsed.Rev = rev;
        parsed.Hash = lines[3].Substring(hashPrefix.Length);
        parsed.HighWater = highWater;
        parsed.Endpoint = endpoint;
        parsed.Lines = style.ToString();
        return true;
    }

    private static bool TryMetadataDecimal(string line, string prefix, long minimum, out long value)
    {
        value = 0;
        if (line == null || !line.StartsWith(prefix, StringComparison.Ordinal)) return false;
        string text = line.Substring(prefix.Length);
        if (text.Length == 0 || text.Length > 19 || text.Length > 1 && text[0] == '0') return false;
        for (int i = 0; i < text.Length; i++) if (text[i] < '0' || text[i] > '9') return false;
        try { value = long.Parse(text, CultureInfo.InvariantCulture); }
        catch (OverflowException) { return false; }
        return value >= minimum;
    }

    private static int KeyIndex(string key)
    {
        for (int i = 0; i < Keys.Length; i++) if (Keys[i] == key) return i;
        return -1;
    }

    private static string CanonicalValue(int index, string raw)
    {
        if (raw == null) return null;
        string value = raw.Trim();
        if (index == 4 || index == 14) return CanonicalRgb(value);
        if (index == 8)
        {
            double decimalNumber;
            if (!double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out decimalNumber)
                || double.IsNaN(decimalNumber) || double.IsInfinity(decimalNumber) || decimalNumber < 1.0 || decimalNumber > 2.5) return null;
            return decimalNumber.ToString(CultureInfo.InvariantCulture);
        }
        if (index == 3 || index == 11) return value == "0" || value == "1" ? value : null;
        int number;
        if (!int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out number)) return null;
        int minimum;
        int maximum;
        switch (index)
        {
            case 0:                                          // opacity: bounded, then raised to the visibility floor.
                if (number < 1 || number > 255) return null;
                if (number < 8) number = 8;
                return number.ToString(CultureInfo.InvariantCulture);
            case 1: case 2: minimum = 8; maximum = 60; break;
            case 5: minimum = 60; maximum = 800; break;
            case 6: minimum = 40; maximum = 600; break;
            case 7: minimum = -45; maximum = 45; break;
            case 9: case 10: minimum = -2000; maximum = 2000; break;
            case 12: minimum = 0; maximum = 8; break;
            case 13: minimum = 0; maximum = 255; break;
            default: return null;
        }
        return number >= minimum && number <= maximum ? number.ToString(CultureInfo.InvariantCulture) : null;
    }

    private static string CanonicalRgb(string value)
    {
        string[] channels = value.Split(',');
        if (channels.Length != 3) return null;
        int[] numbers = new int[3];
        for (int i = 0; i < 3; i++)
            if (!int.TryParse(channels[i].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out numbers[i])
                || numbers[i] < 0 || numbers[i] > 255) return null;
        return numbers[0].ToString(CultureInfo.InvariantCulture) + ","
            + numbers[1].ToString(CultureInfo.InvariantCulture) + ","
            + numbers[2].ToString(CultureInfo.InvariantCulture);
    }

    private static string NormalizeEndpoint(string endpoint)
    {
        string host;
        int port;
        if (!ServerEndpointOverride.TryParse(endpoint, BakedConfig.ServerPort, out host, out port)) return "";
        return host.ToLowerInvariant() + ":" + port.ToString(CultureInfo.InvariantCulture);
    }

    private static byte[] StyleHmacKey()
    {
        string material = (BakedConfig.UninstallKeyHash ?? "") + HmacDomain;
        using (SHA256 sha = SHA256.Create()) return sha.ComputeHash(Encoding.UTF8.GetBytes(material));
    }

    private static string ReadRawSnapshot()
    {
        if (RawSnapshotReaderOverride != null) return RawSnapshotReaderOverride();
        using (RegistryKey key = Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard", false))
        {
            if (key == null) return "";
            object raw = key.GetValue(RegistryValueName);
            return raw as string ?? "";
        }
    }

    private static void WriteRawSnapshot(string value)
    {
        if (RawSnapshotWriterOverride != null)
        {
            RawSnapshotWriterOverride(value);
            return;
        }
        using (RegistryKey key = Registry.LocalMachine.CreateSubKey("SOFTWARE\\NetGuard"))
        {
            if (key == null) throw new InvalidOperationException("cannot open HKLM\\SOFTWARE\\NetGuard for PolicyStyle");
            if (value == null) key.DeleteValue(RegistryValueName, false);
            else key.SetValue(RegistryValueName, value, RegistryValueKind.String);
        }
    }
}

/// <summary>
/// Strict host:port parsing and best-effort persistence for policy-driven server migration.
/// The validated parts are the ONLY values callers may interpolate into transport URLs.
/// </summary>
public static class ServerEndpointOverride
{
    internal static int TestBakedDefaultPortOverride = 0;

    internal static int ResolveBakedDefaultPort()
    {
        return TestBakedDefaultPortOverride > 0 ? TestBakedDefaultPortOverride : BakedConfig.ServerPort;
    }

    public static bool TryParse(string value, int defaultPort, out string host, out int port)
    {
        host = "";
        port = 0;
        if (string.IsNullOrEmpty(value)) return false;
        int colon = value.IndexOf(':');
        if (colon < 0)
        {
            if (defaultPort < 1 || defaultPort > 65535) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char bare = value[i];
                if (!((bare >= 'A' && bare <= 'Z') || (bare >= 'a' && bare <= 'z') ||
                    (bare >= '0' && bare <= '9') || bare == '.' || bare == '-')) return false;
            }
            host = value;
            port = defaultPort;
            return true;
        }
        if (colon <= 0 || colon != value.LastIndexOf(':') || colon == value.Length - 1) return false;
        string candidateHost = value.Substring(0, colon);
        string portText = value.Substring(colon + 1);
        for (int i = 0; i < candidateHost.Length; i++)
        {
            char c = candidateHost[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                (c >= '0' && c <= '9') || c == '.' || c == '-')) return false;
        }
        for (int i = 0; i < portText.Length; i++)
            if (portText[i] < '0' || portText[i] > '9') return false;
        int candidatePort;
        if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out candidatePort) ||
            candidatePort < 1 || candidatePort > 65535) return false;
        host = candidateHost;
        port = candidatePort;
        return true;
    }

    public static string LoadOverride(string filePath)
    {
        try
        {
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return null;
            string raw = File.ReadAllText(filePath, Encoding.ASCII);
            if (raw.IndexOf(':') < 0) return null; // persisted overrides are ALWAYS fully explicit
            string host;
            int port;
            if (!TryParse(raw, 8888, out host, out port)) return null;
            return host + ":" + port.ToString(CultureInfo.InvariantCulture);
        }
        catch { return null; }
    }

    public static void SaveOverride(string filePath, string host, int port)
    {
        try
        {
            string value = (host == null ? "" : host) + ":" + port.ToString(CultureInfo.InvariantCulture);
            string validHost;
            int validPort;
            if (!TryParse(value, port, out validHost, out validPort)) return;
            string parent = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(parent) && !Directory.Exists(parent)) Directory.CreateDirectory(parent);
            File.WriteAllText(filePath, validHost + ":" + validPort.ToString(CultureInfo.InvariantCulture), Encoding.ASCII);
        }
        catch { }
    }

    public static void ClearOverride(string filePath)
    {
        try { if (!string.IsNullOrEmpty(filePath) && File.Exists(filePath)) File.Delete(filePath); }
        catch { }
    }
}

/// <summary>
/// The canonical identity hash of the signed local cache (spec 8.3
/// watch_identity_hash): SHA-256 over NGIDH1 canonical device/hostname/user/
/// session/logon plus the remote endpoint IP the ready write was signed for.
/// The identity must already be normalized (WatchV1IdentityTracker); the hash
/// is NFC-stable so a persisted generation and a re-read wire can never
/// disagree.
/// </summary>
public static class WatchV1PolicyCacheIdentity
{
    public static string Hash(WatchV1Identity identity, string remoteEndpointIp)
    {
        if (identity == null) throw new ArgumentNullException("identity");
        StringBuilder text = new StringBuilder(128);
        text.Append("NGIDH1\n");
        AppendField(text, "deviceId", Nfc(identity.DeviceId));
        AppendField(text, "hostname", Nfc(identity.Hostname));
        AppendField(text, "username", Nfc(identity.Username));
        AppendField(text, "sessionId", identity.SessionId.ToString(CultureInfo.InvariantCulture));
        AppendField(text, "logonId", identity.LogonId.ToString(CultureInfo.InvariantCulture));
        AppendField(text, "remoteEndpointIp", Nfc(remoteEndpointIp));
        byte[] hash;
        using (SHA256 sha = SHA256.Create()) hash = sha.ComputeHash(Encoding.UTF8.GetBytes(text.ToString()));
        StringBuilder hex = new StringBuilder(hash.Length * 2);
        for (int i = 0; i < hash.Length; i++) hex.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
        return hex.ToString();
    }

    private static void AppendField(StringBuilder text, string name, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value == null ? "" : value);
        text.Append(name).Append('=').Append(bytes.Length.ToString(CultureInfo.InvariantCulture))
            .Append(':').Append(value == null ? "" : value).Append('\n');
    }

    private static string Nfc(string value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return value.Normalize(NormalizationForm.FormC);
    }
}

/// <summary>
/// The signed wire codec shared by the writer and the reader. Build emits the
/// fixed metadata, the business KV and the final "#hmac=" line; TryParse
/// verifies the local HMAC and every metadata invariant and fails closed on
/// ANY deviation.
/// </summary>
internal static class WatchV1PolicyCacheWire
{
    internal const string HmacLinePrefix = "#hmac=";

    internal static readonly string[] MetadataKeys = new string[]
    {
        "watch_version", "watch_state", "watch_policy_id", "watch_effective_rev",
        "watch_effective_hash", "watch_identity_hash", "watch_identity_generation",
        "watch_username", "watch_session_id",
        "watch_cache_seq", "watch_high_water_rev", "watch_source"
    };

    internal static string Build(WatchV1CacheState state, string policyId, long effectiveRev,
        string effectiveHash, string identityHash, long identityGeneration,
        string username, long sessionId, long cacheSeq,
        long highWaterRev, string source, string kv, byte[] hmacKey)
    {
        if (username == null) username = "";
        if (username.IndexOf('\n') >= 0 || username.IndexOf('\r') >= 0) username = "";   // never a torn metadata line
        StringBuilder body = new StringBuilder(256 + kv.Length);
        body.Append("watch_version=1\n");
        body.Append("watch_state=").Append(StateText(state)).Append('\n');
        body.Append("watch_policy_id=").Append(policyId).Append('\n');
        body.Append("watch_effective_rev=").Append(effectiveRev.ToString(CultureInfo.InvariantCulture)).Append('\n');
        body.Append("watch_effective_hash=").Append(effectiveHash).Append('\n');
        body.Append("watch_identity_hash=").Append(identityHash).Append('\n');
        body.Append("watch_identity_generation=").Append(identityGeneration.ToString(CultureInfo.InvariantCulture)).Append('\n');
        body.Append("watch_username=").Append(username).Append('\n');
        body.Append("watch_session_id=").Append(sessionId.ToString(CultureInfo.InvariantCulture)).Append('\n');
        body.Append("watch_cache_seq=").Append(cacheSeq.ToString(CultureInfo.InvariantCulture)).Append('\n');
        body.Append("watch_high_water_rev=").Append(highWaterRev.ToString(CultureInfo.InvariantCulture)).Append('\n');
        body.Append("watch_source=").Append(source).Append('\n');
        body.Append(kv);
        if (kv.Length == 0 || kv[kv.Length - 1] != '\n') body.Append('\n');
        string bodyText = body.ToString();
        return bodyText + HmacLinePrefix + HmacHex(hmacKey, bodyText);
    }

    /// <summary>
    /// Verifies the local HMAC and parses the fixed metadata. Returns false
    /// (snapshot null) for ANY deviation: missing wire, CR anywhere, a
    /// missing/misplaced/duplicated/uppercase hmac line, a wrong hmac, wrong
    /// metadata order or values, a state/tuple/source inconsistency, or a KV
    /// block that is empty or carries watch_-prefixed spoof lines.
    /// </summary>
    internal static bool TryParse(string wire, byte[] hmacKey, out WatchV1CacheSnapshot snapshot)
    {
        snapshot = null;
        if (string.IsNullOrEmpty(wire)) return false;
        if (wire.IndexOf('\r') >= 0) return false;                      // fixed LF
        int index = wire.LastIndexOf(HmacLinePrefix, StringComparison.Ordinal);
        if (index <= 0) return false;
        if (wire.IndexOf(HmacLinePrefix, StringComparison.Ordinal) != index) return false;  // exactly one hmac line
        if (wire[wire.Length - 1] == '\n') return false;                // the hmac line ends the text
        if (wire[index - 1] != '\n') return false;                      // on its own line
        string mac = wire.Substring(index + HmacLinePrefix.Length);
        if (!IsLowerHex64(mac)) return false;
        string body = wire.Substring(0, index);
        if (body.Length == 0 || body[body.Length - 1] != '\n') return false;
        if (!string.Equals(HmacHex(hmacKey, body), mac, StringComparison.Ordinal)) return false;

        string[] lines = body.Split('\n');                              // trailing "" from the final LF
        if (lines.Length < MetadataKeys.Length + 2) return false;      // metadata + >=1 KV line
        string[] values = new string[MetadataKeys.Length];
        for (int i = 0; i < MetadataKeys.Length; i++)
        {
            string prefix = MetadataKeys[i] + "=";
            if (!lines[i].StartsWith(prefix, StringComparison.Ordinal)) return false;
            values[i] = lines[i].Substring(prefix.Length);
        }
        StringBuilder kv = new StringBuilder();
        for (int i = MetadataKeys.Length; i < lines.Length - 1; i++)
        {
            if (lines[i].StartsWith("watch_", StringComparison.Ordinal)) return false;
            kv.Append(lines[i]).Append('\n');
        }
        string kvText = kv.ToString();
        if (kvText.Replace("\n", "").Length == 0) return false;

        if (!string.Equals(values[0], "1", StringComparison.Ordinal)) return false;
        WatchV1CacheState state;
        if (!TryParseState(values[1], out state)) return false;
        string policyId = values[2];
        long effectiveRev;
        if (!TryStrictDecimal(values[3], 0, out effectiveRev)) return false;
        string effectiveHash = values[4];
        if (!IsLowerHex64(values[5])) return false;
        long identityGeneration;
        if (!TryStrictDecimal(values[6], 1, out identityGeneration)) return false;
        // Task 14 (spec 8.3): the HMAC-covered plaintext identity pair. The username may be
        // empty (the no-active-user identity); the session id is a non-negative decimal.
        string username = values[7];
        if (username.IndexOf('\r') >= 0) return false;
        long sessionId;
        if (!TryStrictDecimal(values[8], 0, out sessionId)) return false;
        long cacheSeq;
        if (!TryStrictDecimal(values[9], 1, out cacheSeq)) return false;
        long highWaterRev;
        if (!TryStrictDecimal(values[10], 0, out highWaterRev)) return false;
        string source = values[11];
        if (!IsKnownSource(source)) return false;

        if (string.Equals(source, "legacy", StringComparison.Ordinal))
        {
            // The legacy mark (spec 10.1): a legacy-verified cache can ONLY be
            // marked with the EMPTY v1 tuple and high-water 0 - its rev/FNV
            // never enter the Watch anti-rollback.
            if (state != WatchV1CacheState.Ready) return false;
            if (policyId.Length != 0 || effectiveRev != 0 || effectiveHash.Length != 0 || highWaterRev != 0)
                return false;
        }
        else if (state == WatchV1CacheState.Ready)
        {
            if (policyId.Length == 0) return false;
            if (!IsSha256Hash(effectiveHash)) return false;
            if (highWaterRev != effectiveRev) return false;
        }
        else
        {
            // identity-pending / revoked: the EXACT fixed SafeBaseline.
            if (!string.Equals(policyId, WatchV1SafeBaseline.PolicyId, StringComparison.Ordinal)) return false;
            if (effectiveRev != 0 || effectiveHash.Length != 0) return false;
            if (!string.Equals(source, "safe-baseline", StringComparison.Ordinal)) return false;
            if (!string.Equals(kvText, WatchV1SafeBaseline.KvText, StringComparison.Ordinal)) return false;
        }

        WatchV1CacheSnapshot parsed = new WatchV1CacheSnapshot();
        parsed.State = state;
        parsed.PolicyId = policyId;
        parsed.EffectiveRev = effectiveRev;
        parsed.EffectiveHash = effectiveHash;
        parsed.IdentityHash = values[5];
        parsed.IdentityGeneration = identityGeneration;
        parsed.Username = username;
        parsed.SessionId = sessionId;
        parsed.CacheSeq = cacheSeq;
        parsed.HighWaterRev = highWaterRev;
        parsed.Source = source;
        parsed.Kv = kvText;
        snapshot = parsed;
        return true;
    }

    internal static string HmacHex(byte[] key, string body)
    {
        using (HMACSHA256 hmac = new HMACSHA256(key))
        {
            byte[] code = hmac.ComputeHash(Encoding.UTF8.GetBytes(body == null ? "" : body));
            StringBuilder text = new StringBuilder(code.Length * 2);
            for (int i = 0; i < code.Length; i++)
                text.Append(code[i].ToString("x2", CultureInfo.InvariantCulture));
            return text.ToString();
        }
    }

    internal static bool IsSha256Hash(string text)
    {
        if (text == null || text.Length != 7 + 64) return false;
        if (!text.StartsWith("sha256:", StringComparison.Ordinal)) return false;
        return IsLowerHex64(text.Substring(7));
    }

    internal static bool IsLowerHex64(string text)
    {
        if (text == null || text.Length != 64) return false;
        for (int i = 0; i < 64; i++)
        {
            char c = text[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    internal static string StateText(WatchV1CacheState state)
    {
        switch (state)
        {
            case WatchV1CacheState.Ready: return "ready";
            case WatchV1CacheState.IdentityPending: return "identity-pending";
            case WatchV1CacheState.Revoked: return "revoked";
        }
        throw new ArgumentOutOfRangeException("state");
    }

    private static bool TryParseState(string text, out WatchV1CacheState state)
    {
        state = WatchV1CacheState.Ready;
        if (string.Equals(text, "ready", StringComparison.Ordinal)) { state = WatchV1CacheState.Ready; return true; }
        if (string.Equals(text, "identity-pending", StringComparison.Ordinal)) { state = WatchV1CacheState.IdentityPending; return true; }
        if (string.Equals(text, "revoked", StringComparison.Ordinal)) { state = WatchV1CacheState.Revoked; return true; }
        return false;
    }

    private static bool IsKnownSource(string source)
    {
        return string.Equals(source, "watch", StringComparison.Ordinal)
            || string.Equals(source, "version-poll", StringComparison.Ordinal)
            || string.Equals(source, "rebind", StringComparison.Ordinal)
            || string.Equals(source, "legacy", StringComparison.Ordinal)
            || string.Equals(source, "safe-baseline", StringComparison.Ordinal);
    }

    /// <summary>Canonical decimal digits only: no sign, no leading zero.</summary>
    private static bool TryStrictDecimal(string text, long minimum, out long value)
    {
        value = 0;
        if (text == null || text.Length == 0 || text.Length > 19) return false;
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] < '0' || text[i] > '9') return false;
        }
        if (text.Length > 1 && text[0] == '0') return false;
        try
        {
            value = long.Parse(text, CultureInfo.InvariantCulture);
        }
        catch (OverflowException)
        {
            return false;
        }
        return value >= minimum;
    }
}

/// <summary>
/// Writes the signed local policy cache with the spec 5.5 client-side
/// anti-rollback. Thread-safe (one gate serializes the read-decide-write).
/// The caller (Task 10 supervisor) is responsible for the signature,
/// request-correlation and effectiveHash recalculation checks; this writer
/// performs the structural validation and the local revision fencing.
/// </summary>
public sealed class WatchV1CacheWriter
{
    private readonly IWatchV1PolicyCacheStore _store;
    private readonly byte[] _hmacKey;
    private readonly WatchV1PolicyEvent _event;
    private readonly object _gate = new object();

    public WatchV1CacheWriter(IWatchV1PolicyCacheStore store, byte[] localHmacKey, WatchV1PolicyEvent signalEvent)
    {
        if (store == null) throw new ArgumentNullException("store");
        if (localHmacKey == null) throw new ArgumentNullException("localHmacKey");
        _store = store;
        _hmacKey = (byte[])localHmacKey.Clone();
        _event = signalEvent;
    }

    /// <summary>
    /// Writes a VERIFIED ready tuple (the caller already verified the
    /// signature, request correlation, schema and the recalculated
    /// effectiveHash). Returns Rejected without touching HKLM for a lower
    /// rev, an equal rev that is not the identical ready tuple+identity, a
    /// STALE identity generation (below the current fence, even at a higher
    /// rev), or invalid input; Unchanged (no write, no cacheSeq, no event)
    /// for a true duplicate; Written for an accepted new tuple. A missing,
    /// legacy or unverifiable current cache has NO baseline: the first v1
    /// write rebaselines it (the legacy rev/FNV never enter the comparison).
    /// </summary>
    public WatchV1CacheWriteResult WriteReady(string policyId, long effectiveRev, string effectiveHash,
        string kv, WatchV1Identity identity, string remoteEndpointIp, string source)
    {
        if (string.IsNullOrEmpty(policyId)) return WatchV1CacheWriteResult.Rejected;
        if (policyId.IndexOf('\r') >= 0 || policyId.IndexOf('\n') >= 0) return WatchV1CacheWriteResult.Rejected;
        if (effectiveRev < 1) return WatchV1CacheWriteResult.Rejected;
        if (!WatchV1PolicyCacheWire.IsSha256Hash(effectiveHash)) return WatchV1CacheWriteResult.Rejected;
        if (identity == null || identity.IdentityGeneration < 1) return WatchV1CacheWriteResult.Rejected;
        if (!IsReadySource(source)) return WatchV1CacheWriteResult.Rejected;
        string normalizedKv = NormalizeKv(kv);
        if (normalizedKv == null) return WatchV1CacheWriteResult.Rejected;
        string identityHash = WatchV1PolicyCacheIdentity.Hash(identity, remoteEndpointIp);

        lock (_gate)
        {
            WatchV1CacheSnapshot current = ReadCurrent();
            if (current != null)
            {
                // Fix I3: a STALE identity generation can never write the cache
                // again, not even at a higher rev - a legitimate signed 200
                // always carries the current or a higher generation.
                if (identity.IdentityGeneration < current.IdentityGeneration) return WatchV1CacheWriteResult.Rejected;
                if (effectiveRev < current.HighWaterRev) return WatchV1CacheWriteResult.Rejected;
                if (effectiveRev == current.HighWaterRev)
                {
                    // Equal rev: idempotent ONLY for the identical ready
                    // tuple AND identity. identity-pending/revoked can never
                    // be cleared at the same rev, and a different tuple or
                    // identity is always rejected.
                    if (current.State == WatchV1CacheState.Ready
                        && string.Equals(current.PolicyId, policyId, StringComparison.Ordinal)
                        && string.Equals(current.EffectiveHash, effectiveHash, StringComparison.Ordinal)
                        && string.Equals(current.IdentityHash, identityHash, StringComparison.Ordinal))
                        return WatchV1CacheWriteResult.Unchanged;
                    return WatchV1CacheWriteResult.Rejected;
                }
            }
            long cacheSeq = (current == null ? 0 : current.CacheSeq) + 1;
            string wire = WatchV1PolicyCacheWire.Build(WatchV1CacheState.Ready, policyId, effectiveRev,
                effectiveHash, identityHash, identity.IdentityGeneration,
                identity.Username, identity.SessionId, cacheSeq, effectiveRev,
                source, normalizedKv, _hmacKey);
            _store.Save(wire);                       // ONE atomic write; failures propagate
            if (_event != null) _event.Signal();      // only real writes signal
            return WatchV1CacheWriteResult.Written;
        }
    }

    /// <summary>
    /// Enters identity-pending: writes the EXACT fixed SafeBaseline with the
    /// NEW identity hash/generation, PRESERVES the watch high-water, bumps
    /// cacheSeq and signals the event. A previous user's KV can never survive.
    /// A repeated pending write for the SAME identity/generation is
    /// Unchanged; a STALE identity generation (below the current fence) is
    /// Rejected.
    /// </summary>
    public WatchV1CacheWriteResult WriteIdentityPending(WatchV1Identity identity, string remoteEndpointIp)
    {
        return WriteBaseline(WatchV1CacheState.IdentityPending, identity, remoteEndpointIp);
    }

    /// <summary>
    /// Enters revoked after a valid device_revoked: writes the EXACT fixed
    /// SafeBaseline, PRESERVES the watch high-water, bumps cacheSeq and
    /// signals the event, and stops network policy requests (the supervisor,
    /// Task 10). Idempotent when already revoked for the same identity.
    /// </summary>
    public WatchV1CacheWriteResult WriteRevoked(WatchV1Identity identity, string remoteEndpointIp)
    {
        return WriteBaseline(WatchV1CacheState.Revoked, identity, remoteEndpointIp);
    }

    private WatchV1CacheWriteResult WriteBaseline(WatchV1CacheState state, WatchV1Identity identity, string remoteEndpointIp)
    {
        if (identity == null || identity.IdentityGeneration < 1) return WatchV1CacheWriteResult.Rejected;
        string identityHash = WatchV1PolicyCacheIdentity.Hash(identity, remoteEndpointIp);
        lock (_gate)
        {
            WatchV1CacheSnapshot current = ReadCurrent();
            if (current != null)
            {
                if (identity.IdentityGeneration < current.IdentityGeneration)
                    return WatchV1CacheWriteResult.Rejected;   // stale identity cannot regress the fence
                if (current.State == state
                    && string.Equals(current.IdentityHash, identityHash, StringComparison.Ordinal)
                    && current.IdentityGeneration == identity.IdentityGeneration)
                    return WatchV1CacheWriteResult.Unchanged;
            }
            long cacheSeq = (current == null ? 0 : current.CacheSeq) + 1;
            long highWaterRev = current == null ? 0 : current.HighWaterRev;
            string wire = WatchV1PolicyCacheWire.Build(state, WatchV1SafeBaseline.PolicyId, 0, "",
                identityHash, identity.IdentityGeneration,
                identity.Username, identity.SessionId, cacheSeq, highWaterRev,
                "safe-baseline", WatchV1SafeBaseline.KvText, _hmacKey);
            _store.Save(wire);                       // ONE atomic write; failures propagate
            if (_event != null) _event.Signal();      // only real writes signal
            return WatchV1CacheWriteResult.Written;
        }
    }

    /// <summary>
    /// The current verified cache, or null when absent/unverifiable (no
    /// baseline: the next write rebaselines/repairs). A store READ failure
    /// throws to the caller: the writer must never guess a baseline.
    /// </summary>
    private WatchV1CacheSnapshot ReadCurrent()
    {
        string wire = _store.Load();
        WatchV1CacheSnapshot snapshot;
        if (!WatchV1PolicyCacheWire.TryParse(wire, _hmacKey, out snapshot)) return null;
        return snapshot;
    }

    private static bool IsReadySource(string source)
    {
        return string.Equals(source, "watch", StringComparison.Ordinal)
            || string.Equals(source, "version-poll", StringComparison.Ordinal)
            || string.Equals(source, "rebind", StringComparison.Ordinal);
    }

    /// <summary>
    /// Normalizes the business KV to the wire form: CRLF -> LF (the server KV
    /// projection is CRLF on Windows), a trailing LF, and NO lone CR. A KV
    /// with an embedded "#hmac=" line (which would break the OLD consumers'
    /// last-line verification) or watch_-prefixed spoof lines is rejected.
    /// </summary>
    private static string NormalizeKv(string kv)
    {
        if (kv == null) return null;
        string normalized = kv.Replace("\r\n", "\n");
        if (normalized.IndexOf('\r') >= 0) return null;
        if (normalized.IndexOf(WatchV1PolicyCacheWire.HmacLinePrefix, StringComparison.Ordinal) >= 0) return null;
        if (normalized.Replace("\n", "").Length == 0) return null;
        string[] lines = normalized.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            if (lines[i].StartsWith("watch_", StringComparison.Ordinal)) return null;
        }
        if (normalized[normalized.Length - 1] != '\n') normalized += "\n";
        return normalized;
    }
}

/// <summary>
/// Reads and VERIFIES the signed local policy cache. ReadVerified returns
/// null (fail closed) whenever the wire is missing, tampered, malformed or
/// inconsistent; the consumer then applies the same fixed SafeBaseline.
/// </summary>
public sealed class WatchV1CacheReader
{
    private readonly IWatchV1PolicyCacheStore _store;
    private readonly byte[] _hmacKey;

    public WatchV1CacheReader(IWatchV1PolicyCacheStore store, byte[] localHmacKey)
    {
        if (store == null) throw new ArgumentNullException("store");
        if (localHmacKey == null) throw new ArgumentNullException("localHmacKey");
        _store = store;
        _hmacKey = (byte[])localHmacKey.Clone();
    }

    /// <summary>
    /// The verified snapshot, or null on ANY failure (fail closed - never a
    /// partially trusted read). Never performs a network request.
    /// </summary>
    public WatchV1CacheSnapshot ReadVerified()
    {
        try
        {
            string wire = _store.Load();
            WatchV1CacheSnapshot snapshot;
            if (!WatchV1PolicyCacheWire.TryParse(wire, _hmacKey, out snapshot)) return null;
            return snapshot;
        }
        catch
        {
            return null;
        }
    }
}

/// <summary>
/// The local change HINT event (spec 8.4). The SYSTEM service creates the
/// named event with a restricted DACL: SYSTEM/Administrators may set/reset
/// (EVENT_ALL_ACCESS), interactive users (console and remote-interactive) get
/// SYNCHRONIZE|READ_CONTROL only - wait and read the object's security
/// descriptor, no modify right. Consumers open it WAIT-ONLY
/// (OpenEventW with SYNCHRONIZE - a CreateEvent-style open would request
/// EVENT_ALL_ACCESS and be denied by the DACL), wait, then re-read, re-verify
/// and compare cacheSeq; they must never reset. The event is a hint, NOT a
/// security boundary: a lost event is covered by the fixed
/// ConsumerPollIntervalMs local poll, never by a network request.
/// </summary>
public sealed class WatchV1PolicyEvent : IDisposable
{
    /// <summary>The production hint event name (global across sessions).</summary>
    public const string ProductionName = "Global\\NetGuardPolicyCacheChanged";

    /// <summary>
    /// The restricted production DACL: SYSTEM and Administrators get
    /// EVENT_ALL_ACCESS (set/reset); interactive users (S-1-5-4) and
    /// remote-interactive users (S-1-5-14) get 0x120004 = SYNCHRONIZE|
    /// READ_CONTROL|0x4 - wait and read the security descriptor (bit 0x4 is
    /// not a defined event-specific access right); NO modify right, so
    /// consumers cannot set or reset. (Windows events have no
    /// EVENT_QUERY_STATE right; the verified DACL string is unchanged.)
    /// </summary>
    public const string ServiceEventSddl =
        "D:(A;;0x1F0003;;;SY)(A;;0x1F0003;;;BA)(A;;0x120004;;;IU)(A;;0x120004;;;S-1-5-14)";

    /// <summary>
    /// The fixed consumer-side poll that compensates a lost hint event
    /// WITHOUT any network request (spec 8.4).
    /// </summary>
    public const int ConsumerPollIntervalMs = 2000;

    private readonly NativeEventHandle _handle;
    private bool _disposed;

    private WatchV1PolicyEvent(NativeEventHandle handle)
    {
        _handle = handle;
    }

    /// <summary>
    /// Service-side creation with the given restricted DACL SDDL. The event
    /// is manual-reset so ONE set releases every waiter; the service resets
    /// it immediately after each real HKLM write (Signal). Returns null when
    /// the event cannot be created (the caller logs and falls back to the
    /// poll); opening an EXISTING event with the same name succeeds and
    /// ignores the SDDL (it is only applied at creation).
    /// </summary>
    public static WatchV1PolicyEvent CreateServiceEvent(string name, string sddl)
    {
        if (string.IsNullOrEmpty(name)) throw new ArgumentException("event name is required", "name");
        if (string.IsNullOrEmpty(sddl)) throw new ArgumentException("event DACL SDDL is required", "sddl");
        IntPtr descriptor = IntPtr.Zero;
        try
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SddlRevision, out descriptor, IntPtr.Zero))
                return null;
            SecurityAttributes attributes = new SecurityAttributes();
            attributes.Length = Marshal.SizeOf(typeof(SecurityAttributes));
            attributes.SecurityDescriptor = descriptor;
            attributes.InheritHandle = false;
            IntPtr raw = CreateEventW(ref attributes, true, false, name);
            if (raw == IntPtr.Zero) return null;
            return new WatchV1PolicyEvent(new NativeEventHandle(new SafeWaitHandle(raw, true)));
        }
        finally
        {
            if (descriptor != IntPtr.Zero) LocalFree(descriptor);
        }
    }

    /// <summary>
    /// Consumer-side open: SYNCHRONIZE only (wait). Returns null when the
    /// event does not exist yet (the service has not started) or the open is
    /// denied; the caller retries on its poll tick.
    /// </summary>
    public static WatchV1PolicyEvent TryOpenConsumerEvent(string name)
    {
        if (string.IsNullOrEmpty(name)) return null;
        IntPtr raw = OpenEventW(SynchronizeRight, false, name);
        if (raw == IntPtr.Zero) return null;
        return new WatchV1PolicyEvent(new NativeEventHandle(new SafeWaitHandle(raw, true)));
    }

    /// <summary>
    /// Service-only: signals the hint after a REAL HKLM write (set + reset).
    /// Every waiter blocked at the set is released; a waiter that arrives
    /// after the reset misses the hint and is covered by the poll.
    /// </summary>
    public bool Signal()
    {
        if (_handle == null) return false;
        IntPtr raw = _handle.SafeWaitHandle.DangerousGetHandle();
        if (raw == IntPtr.Zero) return false;
        if (!SetEvent(raw)) return false;
        return ResetEvent(raw);
    }

    /// <summary>Consumer-side wait (SYNCHRONIZE). True when the hint fired.</summary>
    public bool WaitOne(int millisecondsTimeout)
    {
        if (_handle == null) return false;
        return _handle.WaitOne(millisecondsTimeout, false);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_handle != null) _handle.Close();
    }

    private sealed class NativeEventHandle : WaitHandle
    {
        internal NativeEventHandle(SafeWaitHandle handle)
        {
            SafeWaitHandle = handle;
        }
    }

    private const uint SddlRevision = 1;
    private const uint SynchronizeRight = 0x00100000;

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool InheritHandle;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string sddl, uint revision, out IntPtr securityDescriptor, IntPtr reserved);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateEventW(
        ref SecurityAttributes attributes,
        [MarshalAs(UnmanagedType.Bool)] bool manualReset,
        [MarshalAs(UnmanagedType.Bool)] bool initialState,
        string name);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenEventW(
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetEvent(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ResetEvent(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}

// ============================================================================
// Task 13 (Watch v1): the full-bundle consumer gate (spec 8.3/8.4/10.2).
//
//   WatchV1BundleMode           Legacy (the default) | Watch. In Watch mode the
//                               Service owns the policy network and the
//                               authenticated heartbeat EXCLUSIVELY; Guard and
//                               Overlay consume ONLY the signed HKLM cache and
//                               the local hint event - never their own policy
//                               HTTP/heartbeat channels.
//   WatchV1BundleGate           ResolveConsumerMode: a local consumer enters
//                               Watch mode ONLY over a VERIFIED v1 wire. Only a
//                               Service whose own bundle gate passed ever
//                               writes one (watch/version-poll/rebind ready
//                               writes and the pending/revoked baselines), so
//                               a verified v1 wire proves the whole bundle -
//                               controlled enablement flag, Guard marker,
//                               Overlay marker - was satisfied on the Service
//                               side. Anything else (an old service's legacy
//                               wires, a user-mode install with no service, a
//                               missing or tampered value) stays Legacy and
//                               keeps the old channels.
//   WatchV1RegistryPolicyCacheStore  the consumer/Service HKLM persistence for
//                               the ONE signed wire value (moved here from
//                               WatermarkService.cs in Task 13 so Guard and
//                               Overlay compile it without WatermarkService.cs;
//                               the semantics are byte-identical).
//   WatchV1ConsumerCapability  the per-install capability markers the Service
//                               bundle gate reads: a Guard/Overlay build with
//                               the Watch consumer writes ONE marker file into
//                               the per-install audit directory (Users-writable,
//                               created by install.cmd); the Service gate
//                               requires BOTH markers before it can ever enter
//                               Watch mode. Old Guard/Overlay builds never
//                               write them, so a partial bundle stays Legacy.
// ============================================================================

/// <summary>The full-bundle mode of a local policy consumer (spec 10.2). Default Legacy.</summary>
public enum WatchV1BundleMode
{
    /// <summary>
    /// The pre-Watch behavior: Guard runs its independent HTTP policy loop, the
    /// Overlay applies policy through its heartbeat responses, and the legacy
    /// 30-second Service pull owns HKLM\SOFTWARE\NetGuard\PolicyCache.
    /// </summary>
    Legacy = 0,

    /// <summary>
    /// The Service owns the policy network and the authenticated heartbeat;
    /// this consumer applies ONLY the verified signed local cache (SafeBaseline
    /// for identity-pending/revoked and for a non-active session) driven by the
    /// local hint event plus the fixed 2-second poll - never a network request.
    /// </summary>
    Watch = 1
}

/// <summary>
/// The consumer-side full-bundle gate (spec 8.3/8.4/10.2). Resolved ONCE at
/// Guard/Overlay startup; a running process never re-resolves its channels
/// mid-run (a Service-side rollback keeps the local-only consumption safe: the
/// tick also consumes legacy wires through the old HMAC verification).
/// </summary>
public static class WatchV1BundleGate
{
    /// <summary>
    /// Watch mode ONLY over a VERIFIED v1 wire: the wire's own metadata
    /// (watch_version=1) plus the local HMAC prove a Watch-capable Service in
    /// Watch mode wrote it - which proves the Service-side bundle gate (the
    /// controlled enablement flag AND both consumer markers) had passed. Every
    /// other local state resolves Legacy and keeps the old channels.
    /// </summary>
    public static WatchV1BundleMode ResolveConsumerMode(WatchV1CacheReader reader)
    {
        if (reader == null) return WatchV1BundleMode.Legacy;
        try
        {
            WatchV1CacheSnapshot snapshot = reader.ReadVerified();
            return snapshot != null ? WatchV1BundleMode.Watch : WatchV1BundleMode.Legacy;
        }
        catch
        {
            return WatchV1BundleMode.Legacy;   // fail closed: a broken cache never enables Watch mode
        }
    }
}

/// <summary>
/// The ONE signed wire value's HKLM persistence, shared by the Service writer
/// and the Guard/Overlay consumers (Task 13 moved it here from
/// WatermarkService.cs so Guard/Overlay compile it without WatermarkService.cs;
/// the semantics are byte-identical). The path is the literal
/// SOFTWARE\NetGuard value PolicyCache - exactly where the legacy v2.16 pull
/// and every old Guard/Overlay already read/write - so a crash can never tear
/// the wire (ONE single-value read/write) and normal users stay read-only.
/// </summary>
public sealed class WatchV1RegistryPolicyCacheStore : IWatchV1PolicyCacheStore
{
    public const string ValueName = "PolicyCache";

    public string Load()
    {
        // Fix I2 (moved verbatim): null only means the key/value truly does not
        // exist. A read failure (security/IO) or a non-REG_SZ corrupted value
        // PROPAGATES - the writer/consumer fails closed instead of silently
        // rebasing and losing the trusted high-water.
        using (RegistryKey key = Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard", false))
        {
            if (key == null) return null;
            object raw = key.GetValue(ValueName);
            if (raw == null) return null;
            string text = raw as string;
            if (text == null)
                throw new InvalidOperationException(
                    "HKLM\\SOFTWARE\\NetGuard\\" + ValueName + " is not a REG_SZ policy cache value");
            return text;
        }
    }

    public void Save(string wire)
    {
        if (wire == null) throw new ArgumentNullException("wire");
        using (RegistryKey key = Registry.LocalMachine.CreateSubKey("SOFTWARE\\NetGuard"))
        {
            if (key == null)
                throw new InvalidOperationException("cannot open HKLM\\SOFTWARE\\NetGuard for writing");
            key.SetValue(ValueName, wire, RegistryValueKind.String);
        }
    }
}

/// <summary>
/// The per-install Watch-consumer capability markers (spec 10.2: the rollout
/// unit is the DEVICE bundle). A Guard/Overlay build with the Watch consumer
/// writes ONE marker file into the shared per-install audit directory at
/// startup (idempotent, best-effort); the Service bundle gate requires BOTH
/// markers before Watch mode can ever start. The audit directory is the one
/// install.cmd already grants Users Modify (Guard/Overlay run as normal users
/// and cannot write HKLM), so no new ACL surface is introduced.
///
/// The marker is a compatibility gate, NOT a security boundary: it proves which
/// consumer BUILDS are installed, never anything about a wire's validity (the
/// wire stays HMAC-verified regardless), and a missing or deleted marker only
/// keeps the conservative Legacy mode.
/// </summary>
public static class WatchV1ConsumerCapability
{
    /// <summary>The capability a Watch-consumer Guard/Overlay build declares (spec 9.1).</summary>
    public const string Capability = "policyWatchV1";

    /// <summary>
    /// The bundle-consumer protocol version carried in every marker. Task 14 raised it to 2:
    /// a protocol-2 consumer parses the plaintext identity wire (watch_username/
    /// watch_session_id, spec 8.3) and compares it against the LOCAL session, so a ready KV
    /// written for user A can never be consumed by session B while the Service is down. A
    /// protocol-1 marker (the Task 13 consumer) REJECTS the protocol-2 wire and freezes on its
    /// startup snapshot, so the Service bundle gate may only ever pass when BOTH markers
    /// declare protocol 2 - old markers keep the whole bundle on Legacy (the safe direction).
    /// </summary>
    public const int BundleProtocol = 2;

    public const string GuardComponent = "guard";
    public const string OverlayComponent = "overlay";
    public const string GuardMarkerFileName = "watch_v1_guard.cap";
    public const string OverlayMarkerFileName = "watch_v1_overlay.cap";

    /// <summary>The exact one-line marker text: "policyWatchV1 1 &lt;component&gt;".</summary>
    public static string MarkerText(string component)
    {
        return Capability + " " + BundleProtocol.ToString(CultureInfo.InvariantCulture) + " " + component;
    }

    /// <summary>The marker file name of a component.</summary>
    public static string MarkerFileName(string component)
    {
        return string.Equals(component, OverlayComponent, StringComparison.Ordinal)
            ? OverlayMarkerFileName : GuardMarkerFileName;
    }

    /// <summary>
    /// True only for the EXACT current marker text (the capability, the bundle
    /// protocol version and the component all match; trailing CR/LF/space
    /// from a CRLF write is tolerated). A wrong capability, an older protocol
    /// version or a wrong component never passes.
    /// </summary>
    public static bool IsCapableMarker(string text, string component)
    {
        if (string.IsNullOrEmpty(text)) return false;
        string normalized = text.TrimEnd('\r', '\n', ' ', '\t');
        return string.Equals(normalized, MarkerText(component), StringComparison.Ordinal);
    }

    /// <summary>
    /// Writes the component's marker (idempotent, best-effort: a failure is
    /// silently ignored - the Service gate just stays Legacy until a later
    /// startup succeeds). Creates the audit directory when missing.
    /// </summary>
    public static void WriteMarker(string auditDir, string component)
    {
        try
        {
            if (string.IsNullOrEmpty(auditDir)) return;
            if (!Directory.Exists(auditDir)) Directory.CreateDirectory(auditDir);
            string path = Path.Combine(auditDir, MarkerFileName(component));
            string want = MarkerText(component) + "\n";
            try
            {
                if (File.Exists(path))
                {
                    string current = File.ReadAllText(path, Encoding.UTF8);
                    if (IsCapableMarker(current, component)) return;   // already published: no rewrite churn
                }
            }
            catch { }
            File.WriteAllText(path, want, new UTF8Encoding(false));
        }
        catch
        {
            // best-effort by design: no marker, no Watch mode (conservative)
        }
    }

    /// <summary>True when the component's current marker proves a Watch-capable build.</summary>
    public static bool TryReadMarker(string auditDir, string component)
    {
        try
        {
            if (string.IsNullOrEmpty(auditDir)) return false;
            string path = Path.Combine(auditDir, MarkerFileName(component));
            if (!File.Exists(path)) return false;
            return IsCapableMarker(File.ReadAllText(path, Encoding.UTF8), component);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Task 14 (the downgrade flow): invalidate BOTH capability markers - the files are deleted
    /// so a later WatchV1BundleEnabled re-set without freshly upgraded protocol-2 consumers can
    /// never pass the Service gate over stale markers, and the three components return to the
    /// Legacy channels until a new Guard/Overlay start republishes them. Best-effort per file;
    /// the deleted flag is returned per component so the downgrade log can name a survivor.
    /// </summary>
    public static bool InvalidateMarkers(string auditDir)
    {
        bool allDeleted = true;
        try
        {
            if (string.IsNullOrEmpty(auditDir)) return false;
            for (int i = 0; i < 2; i++)
            {
                string component = i == 0 ? GuardComponent : OverlayComponent;
                try
                {
                    string path = Path.Combine(auditDir, MarkerFileName(component));
                    if (File.Exists(path)) File.Delete(path);
                }
                catch
                {
                    allDeleted = false;   // an undeletable marker stays Legacy (conservative)
                }
            }
        }
        catch
        {
            return false;
        }
        return allDeleted;
    }
}

/// <summary>
/// Task 14 (spec 8.3): the LOCAL consumer identity - the normalized Environment.UserName and
/// the current WTS session id of THIS Guard/Overlay process. The consumer compares it against
/// the wire's HMAC-covered plaintext watch_username/watch_session_id: a missing field (a
/// protocol-1 wire never verifies) or ANY mismatch applies the SAME fixed SafeBaseline, so the
/// Service being down can never let session B consume user A's ready KV. The username folds
/// EXACTLY like the identity the Service signed (NFC -> ToLowerInvariant -> NFC, the request
/// canonical case-fold), so a persisted generation and a re-read wire can never disagree.
///
/// The two static Override hooks are the test seams (the tests never touch WTS or HKLM);
/// production leaves them null and resolves the real values.
/// </summary>
public static class WatchV1ConsumerIdentity
{
    /// <summary>The test seam for the local username (null in production).</summary>
    public static Func<string> UsernameOverride;
    /// <summary>The test seam for the local session id (null in production).</summary>
    public static Func<long> SessionIdOverride;

    /// <summary>The LOCAL normalized username (the same case-fold the Service signs).</summary>
    public static string CurrentUsername()
    {
        if (UsernameOverride != null)
        {
            try { return NormalizeUsername(UsernameOverride()); }
            catch { return ""; }
        }
        try { return NormalizeUsername(Environment.UserName); }
        catch { return ""; }
    }

    /// <summary>The LOCAL WTS session id of this process (0 when the query fails - a fail-closed mismatch).</summary>
    public static long CurrentSessionId()
    {
        if (SessionIdOverride != null)
        {
            try { return SessionIdOverride(); }
            catch { return 0; }
        }
        try
        {
            uint sessionId;
            if (!ProcessIdToSessionId(GetCurrentProcessId(), out sessionId)) return 0;
            return sessionId;
        }
        catch
        {
            return 0;
        }
    }

    /// <summary>
    /// True only when the VERIFIED wire's plaintext identity equals the LOCAL normalized
    /// username and session id (spec 8.3). A null snapshot never matches. Both usernames are
    /// normalized through the same case-fold, so a persisted generation and a re-read wire
    /// can never disagree.
    /// </summary>
    public static bool MatchesLocalIdentity(WatchV1CacheSnapshot snapshot)
    {
        if (snapshot == null) return false;
        return string.Equals(NormalizeUsername(snapshot.Username), CurrentUsername(), StringComparison.Ordinal)
            && snapshot.SessionId == CurrentSessionId();
    }

    /// <summary>NFC -> ToLowerInvariant -> NFC: the exact request-canonical username fold.</summary>
    public static string NormalizeUsername(string value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return value.Trim().Normalize(NormalizationForm.FormC)
            .ToLowerInvariant().Normalize(NormalizationForm.FormC);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentProcessId();
}
