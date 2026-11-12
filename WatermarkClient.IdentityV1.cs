// ============================================================================
// NetGuard Watch v1 client identity fencing (WatermarkClient.IdentityV1.cs)
// Task 7 of the realtime policy watch plan: the identity the Watch client
// (WatermarkService) fences policies by.
//
//   WatchV1Identity        the fenced identity: normalized device/hostname/
//                          username/sessionId/logonId, the persisted 64-bit
//                          identityGeneration, and the provisioned flag.
//   IWatchV1IdentitySource resolves the current active console identity. Read()
//                          returns null when the identity is UNRESOLVED (a
//                          transient failure); the valid no-active-user
//                          identity (empty/0/0) only when the resolution PROVED
//                          there is no active session.
//   IWatchV1IdentityStore  persists the generation high-water and the last
//                          seen identity as ONE durable record in
//                          SYSTEM/Administrators-writable machine state, so a
//                          normal user can never lower it.
//   WatchV1IdentityTracker ReadCurrent/Advance/Persist. ReadCurrent advances
//                          ONLY when the normalized identity actually changed
//                          (a same-sessionId reuse with a NEW logonId advances;
//                          same-identity unlock/RDP reconnect events and pure
//                          process restarts do not) and persists every advance
//                          before it is returned. An UNRESOLVED source never
//                          advances or persists: the persisted identity is
//                          kept (no fabricated logout, no SafeBaseline churn);
//                          with no baseline it reads NeedsProvisioning and must
//                          be rebuilt only through safe re-registration (Task
//                          14 provisioning).
//   WatchV1SessionSelection deterministic active-session selection over an
//                          enumerated session set: the active console session,
//                          otherwise the smallest active sessionId, else none.
//   WatchV1Credential /    provisioned device credentials, read/missing only:
//   IWatchV1CredentialProvider  TryRead() returns null exactly when the device
//                          is not provisioned (NeedsProvisioning), and
//                          implementations NEVER create or write a default
//                          device secret.
//   WatchV1IdentityCodec   the single durable record format shared by the
//                          registry store (service) and file fixtures (tests).
//
// Compiled into WatermarkService.exe and the Watch v1 client test exe
// (.NET 3.5 / C# 3: no Task/async/await, no System.Text.Json, no HttpClient,
// no RegistryView, no post-3.5 APIs; System/System.Core only).
// ============================================================================

using System;
using System.Globalization;
using System.Text;

public sealed class WatchV1Identity
{
    public WatchV1Identity()
    {
        DeviceId = "";
        Hostname = "";
        Username = "";
    }

    public string DeviceId { get; set; }
    public string Hostname { get; set; }
    public string Username { get; set; }
    public long SessionId { get; set; }
    public long LogonId { get; set; }
    public long IdentityGeneration { get; set; }
    public bool Provisioned { get; set; }

    public bool NeedsProvisioning
    {
        get { return !Provisioned; }
    }

    /// <summary>
    /// True when the normalized device/hostname/username/sessionId/logonId of
    /// both identities are equal (the generation and provisioned flag are not
    /// part of the fenced identity).
    /// </summary>
    public bool SameFenceIdentity(WatchV1Identity other)
    {
        if (other == null) return false;
        return string.Equals(DeviceId, other.DeviceId, StringComparison.Ordinal)
            && string.Equals(Hostname, other.Hostname, StringComparison.Ordinal)
            && string.Equals(Username, other.Username, StringComparison.Ordinal)
            && SessionId == other.SessionId
            && LogonId == other.LogonId;
    }

    public WatchV1Identity Clone()
    {
        WatchV1Identity copy = new WatchV1Identity();
        copy.DeviceId = DeviceId;
        copy.Hostname = Hostname;
        copy.Username = Username;
        copy.SessionId = SessionId;
        copy.LogonId = LogonId;
        copy.IdentityGeneration = IdentityGeneration;
        copy.Provisioned = Provisioned;
        return copy;
    }
}

/// <summary>
/// Resolves the current active console identity (device/hostname/username/
/// sessionId/logonId). The identity source never knows the generation.
///
/// Read() returns NULL when the identity is UNRESOLVED - a transient failure
/// such as session enumeration failing or the active session's user token or
/// name being unreadable. A returned identity is always a RESOLVED state, and
/// the valid no-active-user identity (empty username, sessionId 0, logonId 0)
/// may be returned ONLY when the resolution actually proved there is no active
/// session. The tracker must keep the persisted identity/generation on null
/// and never treat an unresolved read as a logout.
/// </summary>
public interface IWatchV1IdentitySource
{
    WatchV1Identity Read();
}

/// <summary>
/// Persists the identity generation high-water and the last seen identity.
/// Implementations must keep the record in machine state writable only by
/// SYSTEM/Administrators, and must fail (throw) rather than silently accept a
/// state they cannot durably write.
/// </summary>
public interface IWatchV1IdentityStore
{
    /// <summary>The persisted record, or null when no baseline exists.</summary>
    WatchV1Identity Load();

    /// <summary>Persists the record as one atomic single-value write.</summary>
    void Save(WatchV1Identity identity);
}

public sealed class WatchV1IdentityTracker
{
    private readonly IWatchV1IdentitySource _source;
    private readonly IWatchV1IdentityStore _store;
    private readonly object _gate = new object();

    public WatchV1IdentityTracker(IWatchV1IdentitySource source, IWatchV1IdentityStore store)
    {
        if (source == null) throw new ArgumentNullException("source");
        if (store == null) throw new ArgumentNullException("store");
        _source = source;
        _store = store;
    }

    /// <summary>
    /// Observes the current identity and advances the persisted generation when
    /// - and only when - the normalized device/hostname/username/session/logon
    /// actually changed since the persisted record. Every advance is persisted
    /// before it is returned. The caller gets a private copy: mutating it never
    /// changes the tracked state.
    ///
    /// An UNRESOLVED source (Read() returns null) never advances and never
    /// persists: the persisted identity/generation is returned unchanged, so a
    /// transient WTS failure can never fabricate a logout (an A to empty
    /// "change" that churns the generation and the SafeBaseline). With no
    /// persisted baseline an unresolved source returns a NeedsProvisioning
    /// state with generation 0 (never persisted, never a fencing baseline).
    /// </summary>
    public WatchV1Identity ReadCurrent()
    {
        lock (_gate)
        {
            WatchV1Identity observed = _source.Read();
            if (observed == null)
                return Unresolved();
            observed = Normalize(observed);
            WatchV1Identity record = LoadRecord();
            if (record == null)
                return EstablishBaseline(observed);
            if (record.SameFenceIdentity(observed))
                return record.Clone();
            return AdvanceTo(record, observed);
        }
    }

    /// <summary>
    /// Forced advance for a confirmed change the identity source cannot observe
    /// (a local endpoint change or a signed endpoint_rebind_required, Task 10).
    /// The generation stays 64-bit and monotonic and is persisted before the
    /// result is returned.
    ///
    /// An UNRESOLVED source (Read() returns null) never advances: the persisted
    /// identity/generation is returned unchanged. With no durable baseline this
    /// establishes the generation-1 baseline exactly like ReadCurrent on a fresh
    /// store (Provisioned stays false); an endpoint rebind on an unprovisioned
    /// device must NOT rely on this - provisioning (Task 14) establishes the
    /// provisioned baseline, and the supervisor must treat NeedsProvisioning as
    /// no-watch rather than sending generation 1 as fencing authority.
    /// </summary>
    public WatchV1Identity Advance()
    {
        lock (_gate)
        {
            WatchV1Identity observed = _source.Read();
            if (observed == null)
                return Unresolved();
            observed = Normalize(observed);
            WatchV1Identity record = LoadRecord();
            if (record == null)
                return EstablishBaseline(observed);
            return AdvanceTo(record, observed);
        }
    }

    /// <summary>
    /// Re-writes the current durable record. Every advance already persists
    /// immediately, so this is an explicit re-flush hook for out-of-band repairs
    /// (for example the provisioning flow re-writing the provisioned flag).
    /// </summary>
    public void Persist()
    {
        lock (_gate)
        {
            WatchV1Identity record = LoadRecord();
            if (record != null)
                _store.Save(record);
        }
    }

    /// <summary>
    /// An unresolved source read: the persisted identity/generation unchanged
    /// (no advance, no persist), or - with no durable baseline - a
    /// NeedsProvisioning state with generation 0 that is never persisted. An
    /// unresolved read must never be treated as a logout.
    /// </summary>
    private WatchV1Identity Unresolved()
    {
        WatchV1Identity record = LoadRecord();
        if (record != null)
            return record.Clone();
        WatchV1Identity pending = new WatchV1Identity();
        pending.IdentityGeneration = 0;
        pending.Provisioned = false;
        return pending;
    }

    private WatchV1Identity LoadRecord()
    {
        WatchV1Identity record = _store.Load();
        if (record == null) return null;
        if (record.IdentityGeneration < 1) return null;
        return record;
    }

    private WatchV1Identity EstablishBaseline(WatchV1Identity observed)
    {
        // No durable baseline: fresh install or a lost high-water (reinstall).
        // Never silently claim authority over the server fence: the baseline
        // generation is 1 with Provisioned false, so the caller must treat the
        // device as NeedsProvisioning and go through safe re-registration
        // (Task 14) before fencing resumes. The server keeps its own high-water
        // and rejects a lower generation as stale identity.
        WatchV1Identity baseline = observed.Clone();
        baseline.IdentityGeneration = 1;
        baseline.Provisioned = false;
        _store.Save(baseline);
        return baseline.Clone();
    }

    private WatchV1Identity AdvanceTo(WatchV1Identity record, WatchV1Identity observed)
    {
        WatchV1Identity advanced = observed.Clone();
        advanced.IdentityGeneration = record.IdentityGeneration + 1;
        advanced.Provisioned = record.Provisioned;
        _store.Save(advanced);
        return advanced.Clone();
    }

    /// <summary>
    /// Normalizes an observed identity. deviceId is NFC only (the request
    /// canonical case-folds hostname/username but not deviceId); hostname and
    /// username fold exactly like the request canonical form, so the identity
    /// compared here and the identity signed on the wire can never disagree.
    /// The TRIM is local: a source may report padded values and the tracker
    /// still compares them against the trimmed persisted form, so sources do
    /// not need their own trimming. A caller must never pass null here -
    /// unresolved sources (null) are handled before normalization.
    /// </summary>
    private static WatchV1Identity Normalize(WatchV1Identity observed)
    {
        WatchV1Identity normalized = new WatchV1Identity();
        if (observed != null)
        {
            // deviceId keeps its case (the request canonical NFC-folds it only);
            // hostname/username fold exactly like the request canonical form, so
            // the identity compared here and the identity signed on the wire can
            // never disagree.
            normalized.DeviceId = Nfc(observed.DeviceId);
            normalized.Hostname = CaseFold(observed.Hostname);
            normalized.Username = CaseFold(observed.Username);
            normalized.SessionId = observed.SessionId;
            normalized.LogonId = observed.LogonId;
        }
        // No active user is always the fixed triple: empty username with
        // sessionId and logonId 0, whatever a sloppy source reported.
        if (normalized.Username.Length == 0)
        {
            normalized.SessionId = 0;
            normalized.LogonId = 0;
        }
        return normalized;
    }

    private static string Nfc(string value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return value.Trim().Normalize(NormalizationForm.FormC);
    }

    private static string CaseFold(string value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return Nfc(value).ToLowerInvariant().Normalize(NormalizationForm.FormC);
    }
}

/// <summary>
/// Deterministic active-session selection over an enumerated session set:
/// the active console session when it is among the active sessions, otherwise
/// the SMALLEST sessionId among the active sessions (the same session set
/// always selects the same session regardless of enumeration order), or -1
/// when no session in the set is active. WTSActive is 0 (WTS_CONNECTSTATE_CLASS).
/// Kept pure (no P/Invoke) so the selection rule is directly testable.
/// </summary>
public static class WatchV1SessionSelection
{
    public const int WtsActive = 0;

    /// <param name="sessionIds">Session ids, one entry per enumerated session.</param>
    /// <param name="states">WTS_CONNECTSTATE_CLASS values parallel to sessionIds.</param>
    /// <param name="consoleSessionId">The WTSGetActiveConsoleSessionId value, or -1 when there is no console session.</param>
    /// <returns>The selected active session id, or -1 when no session is active.</returns>
    public static int SelectActiveSession(int[] sessionIds, int[] states, int consoleSessionId)
    {
        if (sessionIds == null || states == null) return -1;
        int count = Math.Min(sessionIds.Length, states.Length);
        int smallestActive = -1;
        for (int i = 0; i < count; i++)
        {
            if (states[i] != WtsActive) continue;
            if (sessionIds[i] == consoleSessionId) return sessionIds[i];
            if (smallestActive < 0 || sessionIds[i] < smallestActive) smallestActive = sessionIds[i];
        }
        return smallestActive;
    }
}

public sealed class WatchV1Credential
{
    public WatchV1Credential()
    {
        DeviceId = "";
        KeyId = "";
        Secret = new byte[0];
    }

    public string DeviceId { get; set; }
    public string KeyId { get; set; }
    public byte[] Secret { get; set; }
}

/// <summary>
/// Provisioned device credentials, read/missing only. TryRead() returns null
/// exactly when the device has no provisioned credentials (NeedsProvisioning);
/// implementations NEVER create or write a default device secret - real
/// provisioning is Task 14. A partial or malformed credential reads as missing
/// (fail closed), never as a weaker usable secret.
/// </summary>
public interface IWatchV1CredentialProvider
{
    WatchV1Credential TryRead();
}

/// <summary>
/// The single durable identity record format, shared by the service registry
/// store and the file fixtures:
/// NGID1|&lt;generation&gt;|&lt;provisioned 0|1&gt;|D&lt;len&gt;:&lt;deviceId&gt;|H&lt;len&gt;:&lt;hostname&gt;|U&lt;len&gt;:&lt;username&gt;|S&lt;sessionId&gt;|L&lt;logonId&gt;
/// Length-prefixed strings need no escaping; Decode rejects anything Encode
/// would not have produced (a malformed record has no baseline: the caller must
/// enter NeedsProvisioning instead of silently resetting a high-water).
/// </summary>
public static class WatchV1IdentityCodec
{
    private const string Prefix = "NGID1|";
    private const int MaxDigits = 19;

    public static string Encode(WatchV1Identity identity)
    {
        if (identity == null) throw new ArgumentNullException("identity");
        if (identity.IdentityGeneration < 1)
            throw new InvalidOperationException("identityGeneration starts at 1");
        if (identity.SessionId < 0 || identity.LogonId < 0)
            throw new InvalidOperationException("sessionId and logonId must not be negative");
        return Prefix
            + identity.IdentityGeneration.ToString(CultureInfo.InvariantCulture)
            + "|" + (identity.Provisioned ? "1" : "0")
            + "|D" + Field(identity.DeviceId)
            + "|H" + Field(identity.Hostname)
            + "|U" + Field(identity.Username)
            + "|S" + identity.SessionId.ToString(CultureInfo.InvariantCulture)
            + "|L" + identity.LogonId.ToString(CultureInfo.InvariantCulture);
    }

    public static WatchV1Identity Decode(string text)
    {
        if (text == null) return null;
        int pos = 0;
        long generation;
        long sessionId;
        long logonId;
        if (!TakeLiteral(text, ref pos, Prefix)) return null;
        if (!TakeLong(text, ref pos, '|', out generation)) return null;
        if (generation < 1) return null;
        if (pos >= text.Length || (text[pos] != '0' && text[pos] != '1')) return null;
        bool provisioned = text[pos] == '1';
        pos++;
        if (pos >= text.Length || text[pos] != '|') return null;
        pos++;
        string deviceId;
        string hostname;
        string username;
        if (!TakeField(text, ref pos, 'D', out deviceId)) return null;
        if (!TakeField(text, ref pos, 'H', out hostname)) return null;
        if (!TakeField(text, ref pos, 'U', out username)) return null;
        if (pos >= text.Length || text[pos] != 'S') return null;
        pos++;
        if (!TakeLong(text, ref pos, '|', out sessionId)) return null;
        if (pos >= text.Length || text[pos] != 'L') return null;
        pos++;
        if (!TakeLong(text, ref pos, '\0', out logonId)) return null;
        if (sessionId < 0 || logonId < 0) return null;
        WatchV1Identity identity = new WatchV1Identity();
        identity.DeviceId = deviceId;
        identity.Hostname = hostname;
        identity.Username = username;
        identity.SessionId = sessionId;
        identity.LogonId = logonId;
        identity.IdentityGeneration = generation;
        identity.Provisioned = provisioned;
        return identity;
    }

    private static string Field(string value)
    {
        string text = value == null ? "" : value;
        return text.Length.ToString(CultureInfo.InvariantCulture) + ":" + text;
    }

    private static bool TakeLiteral(string text, ref int pos, string literal)
    {
        if (pos + literal.Length > text.Length) return false;
        if (string.CompareOrdinal(text, pos, literal, 0, literal.Length) != 0) return false;
        pos += literal.Length;
        return true;
    }

    /// <summary>Reads canonical decimal digits (no sign, no leading zero) and the expected terminator ('|' for a middle field, '\0' meaning end of text).</summary>
    private static bool TakeLong(string text, ref int pos, char terminator, out long value)
    {
        value = 0;
        int start = pos;
        while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9')
            pos++;
        if (pos == start) return false;
        if (pos - start > MaxDigits) return false;
        if (text[start] == '0' && pos - start > 1) return false;
        if (terminator == '\0')
        {
            if (pos != text.Length) return false;
        }
        else
        {
            if (pos >= text.Length || text[pos] != terminator) return false;
            pos++;
        }
        try
        {
            value = long.Parse(text.Substring(start, pos - start - (terminator == '\0' ? 0 : 1)), CultureInfo.InvariantCulture);
        }
        catch (OverflowException)
        {
            return false;
        }
        return true;
    }

    private static bool TakeField(string text, ref int pos, char tag, out string value)
    {
        value = null;
        if (pos >= text.Length || text[pos] != tag) return false;
        pos++;
        long length;
        if (!TakeLong(text, ref pos, ':', out length)) return false;
        if (length < 0 || pos + length > text.Length) return false;
        value = text.Substring(pos, (int)length);
        pos += (int)length;
        if (pos >= text.Length || text[pos] != '|') return false;
        pos++;
        return true;
    }
}
