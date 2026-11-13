// Watch v1 durable device credentials, replay admission, and revocation store.
//
// Shared source contract: this file must compile with the .NET Framework 3.5
// C# 3 compiler (build_all.bat server target) and with the .NET 8 server
// projects. No Task/async/await, no System.Text.Json, and no post-.NET 3.5
// APIs outside the guarded durability branch below.
//
// Design (spec sections 5.4, 11.1, 11.2):
//   - Per-device keyId/secret state, credential generation, dual-key rotation
//     overlap, and a signing-only revocation tombstone are persisted in a
//     16-shard append-ahead log under the store root.
//   - Every accepted nonce/requestId pair and the per-device authentication
//     time high-water mark are persisted before TryAdmit reports success.
//     A batch is flushed synchronously with the admission (never longer than
//     the 20 ms batch deadline), so admission waits for the durable flush.
//   - Timestamps must be within +/-120 s of the clock; replay records are kept
//     for the last 300 s and compacted atomically out of the log.
//   - Recovery replays the log and verifies per-record CRC-32 checksums. A torn
//     tail record (crash during append) is truncated; any other checksum or
//     structure failure marks the whole store unusable and every admission
//     fails closed with "unavailable" instead of trusting partial state.
//   - Failed requests never advance the high-water mark and never keep their
//     nonce reserved: a failed batch rolls the tentative in-memory state back.
//   - Durability primitives (write-through append, fsync, atomic replace,
//     directory fsync) are isolated behind IWatchV1Durability. If the platform
//     cannot guarantee a flush, the flush fails and the shard is poisoned until
//     the next recovery; v1 admission is closed, never degraded to a memory log.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public interface IWatchV1Clock
{
    long UtcNowUnixMs { get; }
}

public sealed class WatchV1SystemClock : IWatchV1Clock
{
    public long UtcNowUnixMs
    {
        get { return (DateTime.UtcNow.Ticks - 621355968000000000L) / 10000L; }
    }
}

internal static class WatchV1Time
{
    public static long ParseTimestampUnixMs(string text)
    {
        if (text == null || text.Length != 24)
            throw new FormatException("Watch v1 timestamp must be YYYY-MM-DDTHH:mm:ss.sssZ");
        if (text[4] != '-' || text[7] != '-' || text[10] != 'T' || text[13] != ':'
            || text[16] != ':' || text[19] != '.' || text[23] != 'Z')
            throw new FormatException("Watch v1 timestamp separators are invalid");
        long year = Digits(text, 0, 4);
        long month = Digits(text, 5, 2);
        long day = Digits(text, 8, 2);
        long hour = Digits(text, 11, 2);
        long minute = Digits(text, 14, 2);
        long second = Digits(text, 17, 2);
        long millis = Digits(text, 20, 3);
        if (month < 1 || month > 12) throw new FormatException("Watch v1 timestamp month is invalid");
        if (day < 1 || day > DaysInMonth(year, month)) throw new FormatException("Watch v1 timestamp day is invalid");
        if (hour > 23 || minute > 59 || second > 59) throw new FormatException("Watch v1 timestamp time is invalid");
        return DaysFromCivil(year, month, day) * 86400000L
            + hour * 3600000L + minute * 60000L + second * 1000L + millis;
    }

    public static string FormatTimestampUnixMs(long unixMs)
    {
        long days = FloorDiv(unixMs, 86400000L);
        long remainder = unixMs - days * 86400000L;
        long year, month, day;
        CivilFromDays(days, out year, out month, out day);
        long hour = remainder / 3600000L;
        long minute = (remainder / 60000L) % 60L;
        long second = (remainder / 1000L) % 60L;
        long millis = remainder % 1000L;
        return string.Format(CultureInfo.InvariantCulture,
            "{0:0000}-{1:00}-{2:00}T{3:00}:{4:00}:{5:00}.{6:000}Z",
            year, month, day, hour, minute, second, millis);
    }

    private static long Digits(string text, int start, int count)
    {
        long value = 0;
        for (int i = start; i < start + count; i++)
        {
            char c = text[i];
            if (c < '0' || c > '9') throw new FormatException("Watch v1 timestamp contains a non-digit");
            value = value * 10 + (c - '0');
        }
        return value;
    }

    private static long FloorDiv(long value, long divisor)
    {
        long quotient = value / divisor;
        if ((value % divisor != 0) && ((value < 0) != (divisor < 0))) quotient--;
        return quotient;
    }

    private static long DaysInMonth(long year, long month)
    {
        if (month == 2) return IsLeapYear(year) ? 29 : 28;
        if (month == 4 || month == 6 || month == 9 || month == 11) return 30;
        return 31;
    }

    private static bool IsLeapYear(long year)
    {
        return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    }

    private static long DaysFromCivil(long year, long month, long day)
    {
        year -= month <= 2 ? 1 : 0;
        long era = (year >= 0 ? year : year - 399) / 400;
        long yearOfEra = year - era * 400;
        long dayOfYear = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
        long dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear;
        return era * 146097 + dayOfEra - 719468;
    }

    private static void CivilFromDays(long days, out long year, out long month, out long day)
    {
        days += 719468;
        long era = (days >= 0 ? days : days - 146096) / 146097;
        long dayOfEra = days - era * 146097;
        long yearOfEra = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 - dayOfEra / 146096) / 365;
        year = yearOfEra + era * 400;
        long dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
        long monthPrime = (5 * dayOfYear + 2) / 153;
        day = dayOfYear - (153 * monthPrime + 2) / 5 + 1;
        month = monthPrime + (monthPrime < 10 ? 3 : -9);
        if (month <= 2) year++;
    }
}

internal static class WatchV1Ids
{
    internal static bool ValidIdentifier(string value)
    {
        if (value == null || value.Length == 0 || value.Length > 128) return false;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                || c == '-' || c == '_' || c == '.' || c == ':';
            if (!ok) return false;
        }
        return true;
    }

    internal static bool ValidHex32(string value)
    {
        if (value == null || value.Length != 32) return false;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    internal static bool ValidRemote(string value)
    {
        if (value == null || value.Length == 0 || value.Length > 64) return false;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
                || c == '.' || c == ':';
            if (!ok) return false;
        }
        return true;
    }
}

internal static class WatchV1Fnv
{
    internal static int Hash32(string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        unchecked
        {
            uint hash = 2166136261u;
            for (int i = 0; i < bytes.Length; i++)
            {
                hash ^= bytes[i];
                hash *= 16777619u;
            }
            return (int)(hash % 16u);
        }
    }
}

internal static class WatchV1Crc32
{
    private static readonly uint[] Table = BuildTable();

    private static uint[] BuildTable()
    {
        uint[] table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint value = i;
            for (int bit = 0; bit < 8; bit++)
            {
                value = (value & 1u) != 0 ? 0xEDB88320u ^ (value >> 1) : value >> 1;
            }
            table[i] = value;
        }
        return table;
    }

    internal static uint Compute(byte[] bytes, int offset, int count)
    {
        uint crc = 0xFFFFFFFFu;
        for (int i = 0; i < count; i++)
        {
            crc = Table[(crc ^ bytes[offset + i]) & 0xFF] ^ (crc >> 8);
        }
        return crc ^ 0xFFFFFFFFu;
    }
}

public interface IWatchV1Durability
{
    void EnsureDirectory(string path);
    void DeleteFile(string path);
    IWatchV1DurableFile OpenAppend(string path);
    void AtomicReplace(string sourcePath, string destinationPath);
    void SyncDirectory(string path);
}

public interface IWatchV1DurableFile : IDisposable
{
    void Append(byte[] buffer, int offset, int count);
    void FlushToDisk();
    long Length { get; }
    void Truncate(long length);
}

internal static class WatchV1Win32
{
    // FlushFileBuffers requires a handle opened with GENERIC_WRITE; on a
    // directory this is only possible with FILE_FLAG_BACKUP_SEMANTICS.
    private const uint GenericWrite = 0x40000000u;
    private const uint FileShareReadWriteDelete = 0x00000007u;
    private const uint OpenExisting = 3u;
    private const uint FileFlagBackupSemantics = 0x02000000u;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FlushFileBuffers(SafeFileHandle hFile);

    internal static void FsyncFile(FileStream stream)
    {
        if (!FlushFileBuffers(stream.SafeFileHandle)) throw Win32Failure();
    }

    internal static void FsyncDirectory(string path)
    {
        SafeFileHandle handle = CreateFileW(path, GenericWrite, FileShareReadWriteDelete, IntPtr.Zero,
            OpenExisting, FileFlagBackupSemantics, IntPtr.Zero);
        if (handle == null || handle.IsInvalid) throw Win32Failure();
        try
        {
            if (!FlushFileBuffers(handle)) throw Win32Failure();
        }
        finally
        {
            handle.Dispose();
        }
    }

    private static IOException Win32Failure()
    {
        return new IOException("Watch v1 durability flush failed (win32 error " + Marshal.GetLastWin32Error() + ")");
    }
}

internal sealed class WatchV1FileStreamFile : IWatchV1DurableFile
{
    private readonly FileStream _stream;

    internal WatchV1FileStreamFile(FileStream stream)
    {
        _stream = stream;
    }

    public void Append(byte[] buffer, int offset, int count)
    {
        _stream.Write(buffer, offset, count);
    }

    public void FlushToDisk()
    {
#if NET
        _stream.Flush(true);
#else
        _stream.Flush();
        WatchV1Win32.FsyncFile(_stream);
#endif
    }

    public long Length
    {
        get { return _stream.Length; }
    }

    public void Truncate(long length)
    {
        _stream.SetLength(length);
    }

    public void Dispose()
    {
        _stream.Dispose();
    }
}

public sealed class WatchV1FileDurability : IWatchV1Durability
{
    public void EnsureDirectory(string path)
    {
        if (!Directory.Exists(path)) Directory.CreateDirectory(path);
    }

    public void DeleteFile(string path)
    {
        if (File.Exists(path)) File.Delete(path);
    }

    public IWatchV1DurableFile OpenAppend(string path)
    {
        bool existed = File.Exists(path);
        FileStream stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read, 8192,
            FileOptions.WriteThrough | FileOptions.SequentialScan);
        if (!existed) SyncDirectory(Path.GetDirectoryName(path));
        return new WatchV1FileStreamFile(stream);
    }

    public void AtomicReplace(string sourcePath, string destinationPath)
    {
        string directory = Path.GetDirectoryName(destinationPath);
        if (File.Exists(destinationPath)) File.Replace(sourcePath, destinationPath, null);
        else File.Move(sourcePath, destinationPath);
        SyncDirectory(directory);
    }

    public void SyncDirectory(string path)
    {
#if NET
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            using (FileStream directory = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete))
            {
                directory.Flush(true);
            }
            return;
        }
#endif
        WatchV1Win32.FsyncDirectory(path);
    }
}

public sealed class WatchV1CredentialSeed
{
    public string DeviceId { get; set; }
    public string KeyId { get; set; }
    public byte[] Secret { get; set; }
}

public sealed class WatchV1SigningKey
{
    internal WatchV1SigningKey(string deviceId, string keyId, byte[] secret, long credentialGeneration, bool active, bool signingOnly)
    {
        DeviceId = deviceId;
        KeyId = keyId;
        Secret = secret;
        CredentialGeneration = credentialGeneration;
        Active = active;
        SigningOnly = signingOnly;
    }

    public string DeviceId { get; private set; }
    public string KeyId { get; private set; }
    public byte[] Secret { get; private set; }
    public long CredentialGeneration { get; private set; }
    public bool Active { get; private set; }
    public bool SigningOnly { get; private set; }
}

public sealed class WatchV1SignedError
{
    internal WatchV1SignedError(WatchV1Response response, string signatureBase64)
    {
        Response = response;
        SignatureBase64 = signatureBase64;
    }

    public WatchV1Response Response { get; private set; }
    public string SignatureBase64 { get; private set; }

    public static WatchV1SignedError Create(WatchV1Request request, byte[] signingSecret, int status,
        string errorCode, long retryAfterMs, string serverTimeUtc)
    {
        if (request == null) throw new ArgumentNullException("request");
        if (signingSecret == null) throw new ArgumentNullException("signingSecret");
        if (serverTimeUtc == null || serverTimeUtc.Length == 0) throw new ArgumentNullException("serverTimeUtc");
        WatchV1Response response = new WatchV1Response();
        response.Status = status;
        response.Path = request.Path;
        response.RequestId = request.RequestId;
        response.Nonce = request.Nonce;
        response.ClientWatchId = request.ClientWatchId;
        response.IdentityGeneration = request.IdentityGeneration;
        response.ServerTimeUtc = serverTimeUtc;
        response.Tuple = new WatchV1Tuple();
        response.ErrorCode = errorCode;
        response.RetryAfterMs = retryAfterMs;
        response.Body = ErrorBody(request.WatchVersion, request.RequestId, errorCode, serverTimeUtc, retryAfterMs);
        return new WatchV1SignedError(response,
            WatchV1Crypto.HmacBase64(signingSecret, WatchV1Canonical.ResponseBytes(response)));
    }

    private static byte[] ErrorBody(int watchVersion, string requestId, string errorCode, string serverTimeUtc, long retryAfterMs)
    {
        StringBuilder text = new StringBuilder();
        text.Append("{\"watchVersion\":").Append(watchVersion.ToString(CultureInfo.InvariantCulture))
            .Append(",\"requestId\":\"").Append(EscapeJson(requestId))
            .Append("\",\"errorCode\":\"").Append(EscapeJson(errorCode))
            .Append("\",\"serverTimeUtc\":\"").Append(EscapeJson(serverTimeUtc))
            .Append("\",\"retryAfterMs\":").Append(retryAfterMs.ToString(CultureInfo.InvariantCulture))
            .Append('}');
        return new UTF8Encoding(false, true).GetBytes(text.ToString());
    }

    private static string EscapeJson(string value)
    {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c == '"' || c == '\\')
            {
                text.Append('\\').Append(c);
                continue;
            }
            if (c < 0x20)
            {
                text.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                continue;
            }
            text.Append(c);
        }
        return text.ToString();
    }
}

public sealed class WatchV1Admission
{
    internal WatchV1Admission()
    {
        ErrorCode = "";
        DeviceId = "";
        KeyId = "";
        ServerTimeUtc = "";
    }

    public bool Accepted { get; internal set; }
    public string ErrorCode { get; internal set; }
    public int Status { get; internal set; }
    public long RetryAfterMs { get; internal set; }
    public string DeviceId { get; internal set; }
    public string KeyId { get; internal set; }
    public long CredentialGeneration { get; internal set; }
    public bool SigningOnly { get; internal set; }
    public long AuthTimeUnixMs { get; internal set; }
    public long AuthHighWaterUnixMs { get; internal set; }
    public string ServerTimeUtc { get; internal set; }
    public WatchV1SignedError SignedError { get; internal set; }
}

public sealed class WatchV1CredentialStore
{
    private const int ShardCount = 16;
    private const long SkewWindowMs = 120000L;
    private const long RetentionMs = 300000L;
    private const int MinSecretBytes = 32;
    private const int MaxRecordBytes = 1 << 20;
    private const long CompactThresholdBytes = 1L << 20;
    private const string ErrorBadRequest = "bad_request";
    private const string ErrorUnavailable = "unavailable";
    private const string ErrorUnknownKey = "unknown_key";
    private const string ErrorUnknownDevice = "unknown_device";
    private const string ErrorDeviceRevoked = "device_revoked";
    private const string ErrorClockSkew = "clock_skew";
    private const string ErrorNonceReplay = "nonce_replay";
    private const string ErrorDuplicateKey = "duplicate_key";

    private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);
    private static readonly byte[] HeaderBytes = new byte[]
    {
        (byte)'N', (byte)'G', (byte)'W', (byte)'V', (byte)'1', (byte)'L', (byte)'O', (byte)'G', (byte)'\n'
    };

    private readonly string _root;
    private readonly IWatchV1Clock _clock;
    private readonly IWatchV1Durability _durability;
    private readonly Shard[] _shards;
    private bool _openFailed;

    public WatchV1CredentialStore(string rootDirectory, IWatchV1Clock clock, IWatchV1Durability durability,
        params WatchV1CredentialSeed[] devices)
    {
        if (rootDirectory == null || rootDirectory.Length == 0) throw new ArgumentNullException("rootDirectory");
        if (clock == null) throw new ArgumentNullException("clock");
        WatchV1CredentialSeed[] seeds = devices ?? new WatchV1CredentialSeed[0];
        HashSet<string> seenDeviceIds = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < seeds.Length; i++) ValidateSeed(seeds[i], seenDeviceIds);
        _root = rootDirectory;
        _clock = clock;
        _durability = durability ?? new WatchV1FileDurability();
        _shards = new Shard[ShardCount];
        for (int i = 0; i < ShardCount; i++) _shards[i] = new Shard(ShardPath(i));
        try
        {
            _durability.EnsureDirectory(_root);
            for (int i = 0; i < ShardCount; i++) OpenShard(_shards[i]);
            if (!_openFailed) ApplySeeds(seeds);
        }
        catch (Exception)
        {
            _openFailed = true;
        }
    }

    public bool IsUsable
    {
        get
        {
            if (_openFailed) return false;
            for (int i = 0; i < _shards.Length; i++)
            {
                if (_shards[i].Poisoned) return false;
            }
            return true;
        }
    }

    public WatchV1Admission TryAdmit(WatchV1Request request, string remoteIp, byte[] body)
    {
        if (request == null) throw new ArgumentNullException("request");
        long nowMs = _clock.UtcNowUnixMs;
        WatchV1Admission result = new WatchV1Admission();
        result.ServerTimeUtc = WatchV1Time.FormatTimestampUnixMs(nowMs);
        if (request.WatchVersion != 1
            || !WatchV1Ids.ValidIdentifier(request.DeviceId)
            || !WatchV1Ids.ValidIdentifier(request.KeyId)
            || !WatchV1Ids.ValidRemote(remoteIp)
            || !SameBody(request.Body, body))
            return Reject(result, request, null, null, ErrorBadRequest, 400, 0);
        if (_openFailed)
            return Reject(result, request, null, null, ErrorUnavailable, 503, 1000);
        Shard shard = _shards[ShardIndex(request.DeviceId)];
        DeviceState device = null;
        KeyState key = null;
        PendingRecord record = null;
        ReplayEntry entry = null;
        lock (shard.Sync)
        {
            shard.Devices.TryGetValue(request.DeviceId, out device);
            if (device != null) key = device.FindKey(request.KeyId);
            if (shard.Poisoned)
                return Reject(result, request, device, key, ErrorUnavailable, 503, 1000);
            if (device == null || key == null)
                return Reject(result, request, null, null, ErrorUnknownKey, 401, 0);
            if (device.Revoked)
                return Reject(result, request, device, key, ErrorDeviceRevoked, 403, 0);
            if (!WatchV1Ids.ValidHex32(request.Nonce)
                || !WatchV1Ids.ValidHex32(request.RequestId)
                || request.Nonce == request.RequestId)
                return Reject(result, request, device, key, ErrorBadRequest, 400, 0);
            long authTimeMs;
            try
            {
                authTimeMs = WatchV1Time.ParseTimestampUnixMs(request.Timestamp);
            }
            catch (FormatException)
            {
                return Reject(result, request, device, key, ErrorBadRequest, 400, 0);
            }
            if (authTimeMs > nowMs + SkewWindowMs || authTimeMs < nowMs - SkewWindowMs)
                return Reject(result, request, device, key, ErrorClockSkew, 401, 1000);
            PurgeExpired(shard, device, nowMs);
            if (shard.Nonces.ContainsKey(NonceKey(request.DeviceId, request.Nonce))
                || shard.RequestIds.ContainsKey(NonceKey(request.DeviceId, request.RequestId)))
                return Reject(result, request, device, key, ErrorNonceReplay, 401, 0);
            entry = new ReplayEntry(request.DeviceId, request.Nonce, request.RequestId, authTimeMs,
                device.CredentialGeneration, remoteIp);
            shard.Nonces[NonceKey(request.DeviceId, request.Nonce)] = entry;
            shard.RequestIds[NonceKey(request.DeviceId, request.RequestId)] = entry;
            device.Entries.Add(entry);
            record = new PendingRecord();
            record.Device = device;
            record.Entry = entry;
            record.Bytes = FrameRecord(EncodeAdmission(entry));
            entry.Pending = record;
            shard.Pending.Add(record);
        }
        FlushShard(shard, record);
        lock (shard.Sync)
        {
            if (record.Committed)
            {
                result.Accepted = true;
                result.ErrorCode = "";
                result.DeviceId = device.DeviceId;
                result.KeyId = key.KeyId;
                result.CredentialGeneration = device.CredentialGeneration;
                result.SigningOnly = false;
                result.AuthTimeUnixMs = entry.AuthTimeUnixMs;
                result.AuthHighWaterUnixMs = device.AuthHighWaterUnixMs;
                return result;
            }
            return Reject(result, request, device, key, ErrorUnavailable, 503, 1000);
        }
    }

    public bool Revoke(string deviceId, out string error)
    {
        error = "";
        if (!WatchV1Ids.ValidIdentifier(deviceId))
        {
            error = ErrorBadRequest;
            return false;
        }
        if (_openFailed)
        {
            error = ErrorUnavailable;
            return false;
        }
        Shard shard = _shards[ShardIndex(deviceId)];
        PendingRecord record = new PendingRecord();
        lock (shard.FlushSync)
        {
            lock (shard.Sync)
            {
                DeviceState device;
                if (!shard.Devices.TryGetValue(deviceId, out device) || device == null)
                {
                    error = ErrorUnknownDevice;
                    return false;
                }
                if (device.Revoked)
                {
                    return true;
                }
                record.Device = device;
                record.Snapshot = device.CloneCredentialState();
                device.Revoked = true;
                device.CredentialGeneration = device.CredentialGeneration + 1;
                record.Bytes = FrameRecord(EncodeCredential(device));
                shard.Pending.Add(record);
            }
            FlushShardLocked(shard);
            lock (shard.Sync)
            {
                if (record.Committed)
                {
                    error = "";
                    return true;
                }
                error = ErrorUnavailable;
                return false;
            }
        }
    }

    public bool Rotate(string deviceId, string newKeyId, byte[] newSecret, out string error)
    {
        error = "";
        if (!WatchV1Ids.ValidIdentifier(deviceId) || !WatchV1Ids.ValidIdentifier(newKeyId)
            || newSecret == null || newSecret.Length < MinSecretBytes)
        {
            error = ErrorBadRequest;
            return false;
        }
        if (_openFailed)
        {
            error = ErrorUnavailable;
            return false;
        }
        Shard shard = _shards[ShardIndex(deviceId)];
        PendingRecord record = new PendingRecord();
        lock (shard.FlushSync)
        {
            lock (shard.Sync)
            {
                DeviceState device;
                if (!shard.Devices.TryGetValue(deviceId, out device) || device == null)
                {
                    error = ErrorUnknownDevice;
                    return false;
                }
                if (device.Revoked)
                {
                    error = ErrorDeviceRevoked;
                    return false;
                }
                if (device.CurrentKey.KeyId == newKeyId
                    || (device.OverlapKey != null && device.OverlapKey.KeyId == newKeyId))
                {
                    error = ErrorDuplicateKey;
                    return false;
                }
                record.Device = device;
                record.Snapshot = device.CloneCredentialState();
                device.OverlapKey = device.CurrentKey;
                device.CurrentKey = new KeyState(newKeyId, (byte[])newSecret.Clone());
                device.CredentialGeneration = device.CredentialGeneration + 1;
                record.Bytes = FrameRecord(EncodeCredential(device));
                shard.Pending.Add(record);
            }
            FlushShardLocked(shard);
            lock (shard.Sync)
            {
                if (record.Committed)
                {
                    error = "";
                    return true;
                }
                error = ErrorUnavailable;
                return false;
            }
        }
    }

    public WatchV1SigningKey ReadSigningKey(string deviceId, string keyId)
    {
        if (_openFailed) return null;
        if (!WatchV1Ids.ValidIdentifier(deviceId) || !WatchV1Ids.ValidIdentifier(keyId)) return null;
        Shard shard = _shards[ShardIndex(deviceId)];
        lock (shard.Sync)
        {
            DeviceState device;
            if (!shard.Devices.TryGetValue(deviceId, out device) || device == null) return null;
            KeyState key = device.FindKey(keyId);
            if (key == null) return null;
            return new WatchV1SigningKey(device.DeviceId, key.KeyId, (byte[])key.Secret.Clone(),
                device.CredentialGeneration, !device.Revoked, device.Revoked);
        }
    }

    /// <summary>
    /// True when the device has a durable revocation tombstone (Task 11: the pre-dispatch check
    /// closes the admitted-before-revocation window - a request admitted before the tombstone
    /// committed must not produce a 200/204 write after it). A failed/unusable store reports false:
    /// every admission through it fails closed anyway.
    /// </summary>
    public bool IsRevoked(string deviceId)
    {
        if (_openFailed) return false;
        if (!WatchV1Ids.ValidIdentifier(deviceId)) return false;
        Shard shard = _shards[ShardIndex(deviceId)];
        lock (shard.Sync)
        {
            DeviceState device;
            if (!shard.Devices.TryGetValue(deviceId, out device) || device == null) return false;
            return device.Revoked;
        }
    }

    private static void ValidateSeed(WatchV1CredentialSeed seed, HashSet<string> seenDeviceIds)
    {
        if (seed == null) throw new ArgumentNullException("devices");
        if (!WatchV1Ids.ValidIdentifier(seed.DeviceId))
            throw new ArgumentException("Watch v1 seed deviceId is invalid");
        if (!WatchV1Ids.ValidIdentifier(seed.KeyId))
            throw new ArgumentException("Watch v1 seed keyId is invalid");
        if (seed.Secret == null || seed.Secret.Length < MinSecretBytes)
            throw new ArgumentException("Watch v1 seed secret must be at least 256 bits");
        if (seenDeviceIds.Contains(seed.DeviceId))
            throw new ArgumentException("duplicate Watch v1 seed deviceId: " + seed.DeviceId);
        seenDeviceIds.Add(seed.DeviceId);
    }

    private void ApplySeeds(WatchV1CredentialSeed[] seeds)
    {
        List<Shard> touched = new List<Shard>();
        for (int i = 0; i < seeds.Length; i++)
        {
            Shard shard = _shards[ShardIndex(seeds[i].DeviceId)];
            lock (shard.Sync)
            {
                if (shard.Poisoned || shard.Devices.ContainsKey(seeds[i].DeviceId)) continue;
                DeviceState device = new DeviceState(seeds[i].DeviceId);
                device.CurrentKey = new KeyState(seeds[i].KeyId, (byte[])seeds[i].Secret.Clone());
                device.CredentialGeneration = 1;
                shard.Devices[device.DeviceId] = device;
                PendingRecord record = new PendingRecord();
                record.Device = device;
                record.NewDevice = true;
                record.Bytes = FrameRecord(EncodeCredential(device));
                shard.Pending.Add(record);
                if (!touched.Contains(shard)) touched.Add(shard);
            }
        }
        for (int i = 0; i < touched.Count; i++) FlushShard(touched[i], null);
    }

    private void OpenShard(Shard shard)
    {
        byte[] data = null;
        if (File.Exists(shard.Path)) data = File.ReadAllBytes(shard.Path);
        if (data != null && data.Length > 0)
        {
            bool corrupt;
            bool rewrite;
            RecoverShard(shard, data, _clock.UtcNowUnixMs, out corrupt, out rewrite);
            if (corrupt)
            {
                lock (shard.Sync)
                {
                    shard.Devices.Clear();
                    shard.Nonces.Clear();
                    shard.RequestIds.Clear();
                    shard.Pending.Clear();
                }
                _openFailed = true;
                return;
            }
            if (rewrite)
            {
                CompactShardLocked(shard);
                return;
            }
        }
        lock (shard.Sync)
        {
            shard.ValidLength = data == null ? 0 : data.Length;
        }
    }

    private void RecoverShard(Shard shard, byte[] data, long nowMs, out bool corrupt, out bool rewrite)
    {
        corrupt = false;
        rewrite = false;
        if (data.Length < HeaderBytes.Length)
        {
            if (data.Length > 0) rewrite = true;
            return;
        }
        for (int i = 0; i < HeaderBytes.Length; i++)
        {
            if (data[i] != HeaderBytes[i])
            {
                corrupt = true;
                return;
            }
        }
        int position = HeaderBytes.Length;
        while (position < data.Length)
        {
            if (position + 4 > data.Length)
            {
                rewrite = true;
                return;
            }
            int length = ReadLE32(data, position);
            if (length <= 0 || length > MaxRecordBytes)
            {
                corrupt = true;
                return;
            }
            if (position + 4 + length + 4 > data.Length)
            {
                rewrite = true;
                return;
            }
            byte[] payload = new byte[length];
            Buffer.BlockCopy(data, position + 4, payload, 0, length);
            uint expected = (uint)ReadLE32(data, position + 4 + length);
            if (WatchV1Crc32.Compute(payload, 0, length) != expected)
            {
                if (position + 4 + length + 4 == data.Length) rewrite = true;
                else corrupt = true;
                return;
            }
            try
            {
                ApplyRecord(shard, payload, nowMs, ref rewrite);
            }
            catch (Exception)
            {
                corrupt = true;
                return;
            }
            position += 4 + length + 4;
        }
    }

    private void ApplyRecord(Shard shard, byte[] payload, long nowMs, ref bool rewrite)
    {
        string text = StrictUtf8.GetString(payload);
        string[] fields = text.Split('\n');
        if (fields.Length > 0 && fields[0] == "C") ApplyCredentialRecord(shard, fields);
        else if (fields.Length > 0 && fields[0] == "A") ApplyAdmissionRecord(shard, fields, nowMs, ref rewrite);
        else throw new FormatException("unknown Watch v1 record type");
    }

    private static void ApplyCredentialRecord(Shard shard, string[] fields)
    {
        if (fields.Length < 6) throw new FormatException("credential record is too short");
        if (!WatchV1Ids.ValidIdentifier(fields[1])) throw new FormatException("credential record deviceId is invalid");
        if (fields[2] != "A" && fields[2] != "R") throw new FormatException("credential record state is invalid");
        long generation = WatchV1StrictJson.Int64(fields[3]);
        long highWater = WatchV1StrictJson.Int64(fields[4]);
        long keyCount = WatchV1StrictJson.Int64(fields[5]);
        if (keyCount < 1 || keyCount > 2) throw new FormatException("credential record key count is invalid");
        if (fields.Length != 6 + (int)keyCount * 3) throw new FormatException("credential record field count mismatch");
        KeyState current = null;
        KeyState overlap = null;
        for (int k = 0; k < (int)keyCount; k++)
        {
            string keyId = fields[6 + k * 3];
            byte[] secret = Convert.FromBase64String(fields[7 + k * 3]);
            string role = fields[8 + k * 3];
            if (!WatchV1Ids.ValidIdentifier(keyId)) throw new FormatException("credential record keyId is invalid");
            if (secret.Length < MinSecretBytes) throw new FormatException("credential record secret is too short");
            if (role == "C")
            {
                if (current != null) throw new FormatException("credential record has duplicate current keys");
                current = new KeyState(keyId, secret);
            }
            else if (role == "O")
            {
                if (overlap != null) throw new FormatException("credential record has duplicate overlap keys");
                overlap = new KeyState(keyId, secret);
            }
            else
            {
                throw new FormatException("credential record key role is invalid");
            }
        }
        if (current == null) throw new FormatException("credential record has no current key");
        if (overlap != null && overlap.KeyId == current.KeyId) throw new FormatException("credential record repeats a keyId");
        DeviceState device;
        if (!shard.Devices.TryGetValue(fields[1], out device) || device == null)
        {
            device = new DeviceState(fields[1]);
            shard.Devices[fields[1]] = device;
        }
        device.Revoked = fields[2] == "R";
        if (generation > device.CredentialGeneration) device.CredentialGeneration = generation;
        if (highWater > device.AuthHighWaterUnixMs) device.AuthHighWaterUnixMs = highWater;
        device.CurrentKey = current;
        device.OverlapKey = overlap;
    }

    private static void ApplyAdmissionRecord(Shard shard, string[] fields, long nowMs, ref bool rewrite)
    {
        if (fields.Length != 7) throw new FormatException("admission record field count mismatch");
        if (!WatchV1Ids.ValidIdentifier(fields[1])) throw new FormatException("admission record deviceId is invalid");
        if (!WatchV1Ids.ValidHex32(fields[2])) throw new FormatException("admission record nonce is invalid");
        if (!WatchV1Ids.ValidHex32(fields[3])) throw new FormatException("admission record requestId is invalid");
        long authTime = WatchV1StrictJson.Int64(fields[4]);
        long generation = WatchV1StrictJson.Int64(fields[5]);
        if (!WatchV1Ids.ValidRemote(fields[6])) throw new FormatException("admission record remoteIp is invalid");
        DeviceState device;
        if (!shard.Devices.TryGetValue(fields[1], out device) || device == null)
            throw new FormatException("admission record has no preceding credential record");
        if (authTime > device.AuthHighWaterUnixMs) device.AuthHighWaterUnixMs = authTime;
        if (authTime < nowMs - RetentionMs)
        {
            rewrite = true;
            return;
        }
        ReplayEntry entry = new ReplayEntry(fields[1], fields[2], fields[3], authTime, generation, fields[6]);
        shard.Nonces[NonceKey(fields[1], fields[2])] = entry;
        shard.RequestIds[NonceKey(fields[1], fields[3])] = entry;
        device.Entries.Add(entry);
    }

    private void FlushShard(Shard shard, PendingRecord caller)
    {
        lock (shard.FlushSync)
        {
            if (caller != null)
            {
                lock (shard.Sync)
                {
                    if (caller.Committed || caller.Failed) return;
                }
            }
            FlushShardLocked(shard);
        }
    }

    private void FlushShardLocked(Shard shard)
    {
        PendingRecord[] batch;
        long validLength;
        lock (shard.Sync)
        {
            if (shard.Poisoned)
            {
                FailBatch(shard, shard.Pending.ToArray());
                shard.Pending.Clear();
                return;
            }
            if (shard.Pending.Count == 0) return;
            batch = shard.Pending.ToArray();
            shard.Pending.Clear();
            validLength = shard.ValidLength;
        }
        byte[] blob = JoinRecordBytes(batch, validLength == 0);
        long newValidLength = validLength + blob.Length;
        IWatchV1DurableFile file = null;
        bool flushed = false;
        try
        {
            file = _durability.OpenAppend(shard.Path);
            file.Append(blob, 0, blob.Length);
            file.FlushToDisk();
            flushed = true;
        }
        catch (Exception)
        {
            if (file != null)
            {
                try { file.Truncate(validLength); }
                catch (Exception) { }
                try { file.FlushToDisk(); }
                catch (Exception) { }
                try { file.Dispose(); }
                catch (Exception) { }
            }
        }
        if (!flushed)
        {
            lock (shard.Sync)
            {
                shard.Poisoned = true;
                FailBatch(shard, batch);
            }
            return;
        }
        // FlushToDisk returned: the batch is durable. This is the commit point;
        // commit in memory before closing the handle so that no later failure
        // (including a close failure) can leave a durable record uncommitted or
        // retroactively drop it from the in-memory replay index.
        lock (shard.Sync)
        {
            for (int i = 0; i < batch.Length; i++) CommitRecord(batch[i]);
            shard.ValidLength = newValidLength;
        }
        try
        {
            if (file != null) file.Dispose();
        }
        catch (Exception)
        {
            // The batch stays committed; only later flushes fail closed.
            lock (shard.Sync)
            {
                shard.Poisoned = true;
            }
        }
        if (!shard.Poisoned && newValidLength > CompactThresholdBytes)
        {
            try
            {
                CompactShardLocked(shard);
            }
            catch (Exception)
            {
                lock (shard.Sync)
                {
                    shard.Poisoned = true;
                }
            }
        }
    }

    private void CompactShardLocked(Shard shard)
    {
        long nowMs = _clock.UtcNowUnixMs;
        byte[] blob;
        lock (shard.Sync)
        {
            PurgeShardLocked(shard, nowMs);
            blob = EncodeSnapshotLocked(shard);
        }
        string temp = shard.Path + ".tmp";
        IWatchV1DurableFile file = null;
        try
        {
            try
            {
                if (File.Exists(temp)) _durability.DeleteFile(temp);
            }
            catch (Exception) { }
            file = _durability.OpenAppend(temp);
            file.Append(blob, 0, blob.Length);
            file.FlushToDisk();
            file.Dispose();
            file = null;
            _durability.AtomicReplace(temp, shard.Path);
        }
        finally
        {
            if (file != null)
            {
                try { file.Dispose(); }
                catch (Exception) { }
            }
        }
        lock (shard.Sync)
        {
            shard.ValidLength = blob.Length;
        }
    }

    private static void PurgeShardLocked(Shard shard, long nowMs)
    {
        List<DeviceState> devices = new List<DeviceState>(shard.Devices.Values);
        for (int i = 0; i < devices.Count; i++) PurgeExpired(shard, devices[i], nowMs);
    }

    private static void PurgeExpired(Shard shard, DeviceState device, long nowMs)
    {
        long cutoff = nowMs - RetentionMs;
        for (int i = device.Entries.Count - 1; i >= 0; i--)
        {
            ReplayEntry entry = device.Entries[i];
            // Never purge an in-flight admission batch entry: its batch has not
            // resolved yet, so dropping it here would let the same nonce be
            // admitted again while (or after) its own flush commits.
            if (entry.Pending != null) continue;
            if (entry.AuthTimeUnixMs >= cutoff) continue;
            RemoveIfSame(shard.Nonces, NonceKey(entry.DeviceId, entry.Nonce), entry);
            RemoveIfSame(shard.RequestIds, NonceKey(entry.DeviceId, entry.RequestId), entry);
            device.Entries.RemoveAt(i);
        }
    }

    private static byte[] EncodeSnapshotLocked(Shard shard)
    {
        List<DeviceState> devices = new List<DeviceState>(shard.Devices.Values);
        devices.Sort(delegate(DeviceState left, DeviceState right)
        {
            return string.CompareOrdinal(left.DeviceId, right.DeviceId);
        });
        List<ReplayEntry> entries = new List<ReplayEntry>();
        for (int d = 0; d < devices.Count; d++)
        {
            List<ReplayEntry> deviceEntries = devices[d].Entries;
            for (int i = 0; i < deviceEntries.Count; i++)
            {
                if (deviceEntries[i].Pending == null) entries.Add(deviceEntries[i]);
            }
        }
        entries.Sort(delegate(ReplayEntry left, ReplayEntry right)
        {
            int order = string.CompareOrdinal(left.DeviceId, right.DeviceId);
            if (order != 0) return order;
            if (left.AuthTimeUnixMs != right.AuthTimeUnixMs)
                return left.AuthTimeUnixMs < right.AuthTimeUnixMs ? -1 : 1;
            return string.CompareOrdinal(left.Nonce, right.Nonce);
        });
        List<byte[]> parts = new List<byte[]>();
        parts.Add(HeaderBytes);
        for (int d = 0; d < devices.Count; d++) parts.Add(FrameRecord(EncodeCredential(devices[d])));
        for (int i = 0; i < entries.Count; i++) parts.Add(FrameRecord(EncodeAdmission(entries[i])));
        return JoinParts(parts);
    }

    private static byte[] EncodeCredential(DeviceState device)
    {
        StringBuilder text = new StringBuilder();
        text.Append("C\n").Append(device.DeviceId).Append('\n')
            .Append(device.Revoked ? "R" : "A").Append('\n')
            .Append(device.CredentialGeneration.ToString(CultureInfo.InvariantCulture)).Append('\n')
            .Append(device.AuthHighWaterUnixMs.ToString(CultureInfo.InvariantCulture)).Append('\n');
        int keyCount = device.OverlapKey != null ? 2 : 1;
        text.Append(keyCount.ToString(CultureInfo.InvariantCulture)).Append('\n');
        AppendKeyLine(text, device.CurrentKey, "C");
        if (device.OverlapKey != null)
        {
            text.Append('\n');
            AppendKeyLine(text, device.OverlapKey, "O");
        }
        return StrictUtf8.GetBytes(text.ToString());
    }

    private static void AppendKeyLine(StringBuilder text, KeyState key, string role)
    {
        text.Append(key.KeyId).Append('\n')
            .Append(Convert.ToBase64String(key.Secret)).Append('\n')
            .Append(role);
    }

    private static byte[] EncodeAdmission(ReplayEntry entry)
    {
        StringBuilder text = new StringBuilder();
        text.Append("A\n").Append(entry.DeviceId).Append('\n')
            .Append(entry.Nonce).Append('\n')
            .Append(entry.RequestId).Append('\n')
            .Append(entry.AuthTimeUnixMs.ToString(CultureInfo.InvariantCulture)).Append('\n')
            .Append(entry.CredentialGeneration.ToString(CultureInfo.InvariantCulture)).Append('\n')
            .Append(entry.RemoteIp);
        return StrictUtf8.GetBytes(text.ToString());
    }

    private static byte[] FrameRecord(byte[] payload)
    {
        byte[] record = new byte[4 + payload.Length + 4];
        WriteLE32(record, 0, payload.Length);
        Buffer.BlockCopy(payload, 0, record, 4, payload.Length);
        WriteLE32(record, 4 + payload.Length, unchecked((int)WatchV1Crc32.Compute(payload, 0, payload.Length)));
        return record;
    }

    private static byte[] JoinRecordBytes(PendingRecord[] batch, bool prependHeader)
    {
        int total = prependHeader ? HeaderBytes.Length : 0;
        for (int i = 0; i < batch.Length; i++) total += batch[i].Bytes.Length;
        byte[] blob = new byte[total];
        int offset = 0;
        if (prependHeader)
        {
            Buffer.BlockCopy(HeaderBytes, 0, blob, 0, HeaderBytes.Length);
            offset = HeaderBytes.Length;
        }
        for (int i = 0; i < batch.Length; i++)
        {
            Buffer.BlockCopy(batch[i].Bytes, 0, blob, offset, batch[i].Bytes.Length);
            offset += batch[i].Bytes.Length;
        }
        return blob;
    }

    private static byte[] JoinParts(List<byte[]> parts)
    {
        int total = 0;
        for (int i = 0; i < parts.Count; i++) total += parts[i].Length;
        byte[] blob = new byte[total];
        int offset = 0;
        for (int i = 0; i < parts.Count; i++)
        {
            Buffer.BlockCopy(parts[i], 0, blob, offset, parts[i].Length);
            offset += parts[i].Length;
        }
        return blob;
    }

    private static void WriteLE32(byte[] buffer, int offset, int value)
    {
        buffer[offset] = (byte)(value & 0xFF);
        buffer[offset + 1] = (byte)((value >> 8) & 0xFF);
        buffer[offset + 2] = (byte)((value >> 16) & 0xFF);
        buffer[offset + 3] = (byte)((value >> 24) & 0xFF);
    }

    private static int ReadLE32(byte[] buffer, int offset)
    {
        return (buffer[offset] & 0xFF)
            | ((buffer[offset + 1] & 0xFF) << 8)
            | ((buffer[offset + 2] & 0xFF) << 16)
            | ((buffer[offset + 3] & 0xFF) << 24);
    }

    private static void CommitRecord(PendingRecord record)
    {
        record.Committed = true;
        if (record.Entry == null) return;
        record.Entry.Pending = null;
        if (record.Entry.AuthTimeUnixMs > record.Device.AuthHighWaterUnixMs)
        {
            record.Device.AuthHighWaterUnixMs = record.Entry.AuthTimeUnixMs;
        }
    }

    private static void FailBatch(Shard shard, PendingRecord[] batch)
    {
        for (int i = 0; i < batch.Length; i++)
        {
            PendingRecord record = batch[i];
            if (record.Entry != null)
            {
                RemoveIfSame(shard.Nonces, NonceKey(record.Entry.DeviceId, record.Entry.Nonce), record.Entry);
                RemoveIfSame(shard.RequestIds, NonceKey(record.Entry.DeviceId, record.Entry.RequestId), record.Entry);
                record.Device.Entries.Remove(record.Entry);
            }
            if (record.Snapshot != null) record.Device.RestoreCredentialState(record.Snapshot);
            else if (record.NewDevice) shard.Devices.Remove(record.Device.DeviceId);
            record.Failed = true;
        }
    }

    private static void RemoveIfSame(Dictionary<string, ReplayEntry> map, string key, ReplayEntry entry)
    {
        ReplayEntry existing;
        if (map.TryGetValue(key, out existing) && existing == entry) map.Remove(key);
    }

    private static WatchV1Admission Reject(WatchV1Admission result, WatchV1Request request, DeviceState device,
        KeyState key, string errorCode, int status, long retryAfterMs)
    {
        result.Accepted = false;
        result.ErrorCode = errorCode;
        result.Status = status;
        result.RetryAfterMs = retryAfterMs;
        if (device != null)
        {
            result.DeviceId = device.DeviceId;
            result.CredentialGeneration = device.CredentialGeneration;
            result.SigningOnly = device.Revoked;
        }
        if (key != null)
        {
            result.KeyId = key.KeyId;
            result.SignedError = WatchV1SignedError.Create(request, key.Secret, status, errorCode, retryAfterMs,
                result.ServerTimeUtc);
        }
        return result;
    }

    private static bool SameBody(byte[] declared, byte[] actual)
    {
        if (declared == null || actual == null) return true;
        if (declared.Length != actual.Length) return false;
        for (int i = 0; i < declared.Length; i++)
        {
            if (declared[i] != actual[i]) return false;
        }
        return true;
    }

    private string ShardPath(int index)
    {
        return Path.Combine(_root, "watch-shard-" + index.ToString("00", CultureInfo.InvariantCulture) + ".log");
    }

    private static int ShardIndex(string deviceId)
    {
        return WatchV1Fnv.Hash32(deviceId) % ShardCount;
    }

    private static string NonceKey(string deviceId, string value)
    {
        return deviceId + "\u0001" + value;
    }

    private sealed class Shard
    {
        internal readonly string Path;
        internal readonly object Sync = new object();
        internal readonly object FlushSync = new object();
        internal readonly Dictionary<string, DeviceState> Devices = new Dictionary<string, DeviceState>(StringComparer.Ordinal);
        internal readonly Dictionary<string, ReplayEntry> Nonces = new Dictionary<string, ReplayEntry>(StringComparer.Ordinal);
        internal readonly Dictionary<string, ReplayEntry> RequestIds = new Dictionary<string, ReplayEntry>(StringComparer.Ordinal);
        internal readonly List<PendingRecord> Pending = new List<PendingRecord>();
        internal long ValidLength;
        internal bool Poisoned;

        internal Shard(string path)
        {
            Path = path;
        }
    }

    private sealed class DeviceState
    {
        internal readonly string DeviceId;
        internal bool Revoked;
        internal long CredentialGeneration;
        internal long AuthHighWaterUnixMs;
        internal KeyState CurrentKey;
        internal KeyState OverlapKey;
        internal readonly List<ReplayEntry> Entries = new List<ReplayEntry>();

        internal DeviceState(string deviceId)
        {
            DeviceId = deviceId;
        }

        internal DeviceState CloneCredentialState()
        {
            DeviceState copy = new DeviceState(DeviceId);
            copy.Revoked = Revoked;
            copy.CredentialGeneration = CredentialGeneration;
            copy.AuthHighWaterUnixMs = AuthHighWaterUnixMs;
            copy.CurrentKey = CurrentKey;
            copy.OverlapKey = OverlapKey;
            return copy;
        }

        internal void RestoreCredentialState(DeviceState snapshot)
        {
            Revoked = snapshot.Revoked;
            if (snapshot.CredentialGeneration > CredentialGeneration) CredentialGeneration = snapshot.CredentialGeneration;
            if (snapshot.AuthHighWaterUnixMs > AuthHighWaterUnixMs) AuthHighWaterUnixMs = snapshot.AuthHighWaterUnixMs;
            CurrentKey = snapshot.CurrentKey;
            OverlapKey = snapshot.OverlapKey;
        }

        internal KeyState FindKey(string keyId)
        {
            if (CurrentKey != null && string.CompareOrdinal(CurrentKey.KeyId, keyId) == 0) return CurrentKey;
            if (OverlapKey != null && string.CompareOrdinal(OverlapKey.KeyId, keyId) == 0) return OverlapKey;
            return null;
        }
    }

    private sealed class KeyState
    {
        internal readonly string KeyId;
        internal readonly byte[] Secret;

        internal KeyState(string keyId, byte[] secret)
        {
            KeyId = keyId;
            Secret = secret;
        }
    }

    private sealed class ReplayEntry
    {
        internal readonly string DeviceId;
        internal readonly string Nonce;
        internal readonly string RequestId;
        internal readonly long AuthTimeUnixMs;
        internal readonly long CredentialGeneration;
        internal readonly string RemoteIp;
        internal PendingRecord Pending;

        internal ReplayEntry(string deviceId, string nonce, string requestId, long authTimeUnixMs,
            long credentialGeneration, string remoteIp)
        {
            DeviceId = deviceId;
            Nonce = nonce;
            RequestId = requestId;
            AuthTimeUnixMs = authTimeUnixMs;
            CredentialGeneration = credentialGeneration;
            RemoteIp = remoteIp;
        }
    }

    private sealed class PendingRecord
    {
        internal DeviceState Device;
        internal ReplayEntry Entry;
        internal DeviceState Snapshot;
        internal bool NewDevice;
        internal byte[] Bytes;
        internal bool Committed;
        internal bool Failed;
    }
}
