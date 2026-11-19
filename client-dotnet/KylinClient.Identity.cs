using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;

namespace NetGuard.Kylin
{
    /// <summary>The native fenced identity. WTS numeric fields have no Linux meaning.</summary>
    public sealed class KylinIdentity
    {
        public KylinIdentity()
        {
            DeviceId = "";
            Hostname = "";
            Username = "";
            LoginSessionId = "";
        }

        public string DeviceId { get; set; }
        public string Hostname { get; set; }
        public string Username { get; set; }
        public string LoginSessionId { get; set; }
        public uint Uid { get; set; }
        public uint LoginUid { get; set; }
        public long IdentityGeneration { get; set; }
        public bool Provisioned { get; set; }
        public bool Resolved { get; set; }

        /// <summary>Never populate these Watch fields from logind/loginuid.</summary>
        public long SessionId { get { return 0; } }
        public long LogonId { get { return 0; } }

        public bool SameFenceIdentity(KylinIdentity other)
        {
            if (other == null) return false;
            return string.Equals(DeviceId, other.DeviceId, StringComparison.Ordinal)
                && string.Equals(Hostname, other.Hostname, StringComparison.Ordinal)
                && string.Equals(Username, other.Username, StringComparison.Ordinal)
                && string.Equals(LoginSessionId, other.LoginSessionId, StringComparison.Ordinal)
                && Uid == other.Uid && LoginUid == other.LoginUid;
        }

        public KylinIdentity Clone()
        {
            return new KylinIdentity
            {
                DeviceId = DeviceId,
                Hostname = Hostname,
                Username = Username,
                LoginSessionId = LoginSessionId,
                Uid = Uid,
                LoginUid = LoginUid,
                IdentityGeneration = IdentityGeneration,
                Provisioned = Provisioned,
                Resolved = Resolved
            };
        }
    }

    public interface IKylinIdentityStore
    {
        KylinIdentity Load();
        void Save(KylinIdentity identity);
    }

    /// <summary>Atomic machine-data identity record; malformed/read-failed state never resets a fence.</summary>
    public sealed class KylinIdentityFileStore : IKylinIdentityStore
    {
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private readonly IPosixPermissions _permissions;

        public KylinIdentityFileStore(KylinPolicyStore policyStore, IPosixPermissions permissions = null)
        {
            if (policyStore == null) throw new ArgumentNullException("policyStore");
            IdentityPath = Path.Combine(policyStore.MachineDataRoot, "identity-v1.json");
            _permissions = permissions ?? new NativePosixPermissions();
        }

        public string IdentityPath { get; private set; }

        public KylinIdentity Load()
        {
            if (!File.Exists(IdentityPath)) return null;
            if (new FileInfo(IdentityPath).Length > 1024 * 1024)
                throw new InvalidDataException("identity record is too large");
            using (JsonDocument document = JsonDocument.Parse(File.ReadAllText(IdentityPath, Utf8)))
            {
                if (document.RootElement.ValueKind != JsonValueKind.Object)
                    throw new InvalidDataException("identity record is invalid");
                HashSet<string> fields = new HashSet<string>(StringComparer.Ordinal);
                foreach (JsonProperty property in document.RootElement.EnumerateObject())
                    if (!fields.Add(property.Name)) throw new InvalidDataException("identity record has duplicate fields");
                string[] expected = { "deviceId", "hostname", "username", "loginSessionId", "uid", "loginUid", "identityGeneration", "provisioned" };
                if (fields.Count != expected.Length || !fields.SetEquals(expected))
                    throw new InvalidDataException("identity record fields are invalid");
                JsonElement root = document.RootElement;
                KylinIdentity identity = new KylinIdentity
                {
                    DeviceId = RequiredString(root, "deviceId"),
                    Hostname = RequiredString(root, "hostname"),
                    Username = RequiredString(root, "username"),
                    LoginSessionId = RequiredString(root, "loginSessionId"),
                    Uid = RequiredUInt(root, "uid"),
                    LoginUid = RequiredUInt(root, "loginUid"),
                    IdentityGeneration = RequiredInt64(root, "identityGeneration"),
                    Provisioned = RequiredBoolean(root, "provisioned"),
                    Resolved = true
                };
                Validate(identity);
                return identity;
            }
        }

        public void Save(KylinIdentity identity)
        {
            if (identity == null) throw new ArgumentNullException("identity");
            if (!identity.Resolved) throw new InvalidOperationException("an unresolved identity cannot be persisted");
            Validate(identity);
            string directory = Path.GetDirectoryName(IdentityPath);
            Directory.CreateDirectory(directory);
            string temporary = IdentityPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (FileStream stream = new FileStream(temporary, FileMode.CreateNew,
                    FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    _permissions.SetMode(temporary, KylinPolicyStore.CredentialMode);
                    using (Utf8JsonWriter writer = new Utf8JsonWriter(stream))
                    {
                        writer.WriteStartObject();
                        writer.WriteString("deviceId", identity.DeviceId);
                        writer.WriteString("hostname", identity.Hostname);
                        writer.WriteString("username", identity.Username);
                        writer.WriteString("loginSessionId", identity.LoginSessionId);
                        writer.WriteNumber("uid", identity.Uid);
                        writer.WriteNumber("loginUid", identity.LoginUid);
                        writer.WriteNumber("identityGeneration", identity.IdentityGeneration);
                        writer.WriteBoolean("provisioned", identity.Provisioned);
                        writer.WriteEndObject();
                        writer.Flush();
                    }
                    stream.Flush(true);
                }
                File.Move(temporary, IdentityPath, true);
                _permissions.SetMode(IdentityPath, KylinPolicyStore.CredentialMode);
            }
            catch
            {
                try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
                throw;
            }
        }

        private static string RequiredString(JsonElement root, string name)
        {
            JsonElement value = root.GetProperty(name);
            if (value.ValueKind != JsonValueKind.String) throw new InvalidDataException("identity string field is invalid");
            return value.GetString();
        }

        private static uint RequiredUInt(JsonElement root, string name)
        {
            uint value;
            if (!root.GetProperty(name).TryGetUInt32(out value)) throw new InvalidDataException("identity UInt32 field is invalid");
            return value;
        }

        private static long RequiredInt64(JsonElement root, string name)
        {
            long value;
            if (!root.GetProperty(name).TryGetInt64(out value)) throw new InvalidDataException("identity Int64 field is invalid");
            return value;
        }

        private static bool RequiredBoolean(JsonElement root, string name)
        {
            JsonElement value = root.GetProperty(name);
            if (value.ValueKind == JsonValueKind.True) return true;
            if (value.ValueKind == JsonValueKind.False) return false;
            throw new InvalidDataException("identity Boolean field is invalid");
        }

        private static void Validate(KylinIdentity identity)
        {
            if (identity.DeviceId == null || identity.Hostname == null || identity.Username == null
                || identity.LoginSessionId == null || identity.IdentityGeneration < 1)
                throw new InvalidDataException("identity record is incomplete");
            bool noActiveUser = identity.Username.Length == 0;
            if (noActiveUser && (identity.LoginSessionId.Length != 0 || identity.Uid != 0 || identity.LoginUid != 0))
                throw new InvalidDataException("no-active-user identity is inconsistent");
            if (!noActiveUser && identity.LoginSessionId.Length == 0)
                throw new InvalidDataException("active identity has no logind session");
            if (identity.LoginUid == uint.MaxValue) throw new InvalidDataException("audit loginuid is unset");
        }
    }

    /// <summary>
    /// Advances and persists only resolved fence changes. An unresolved source returns
    /// the durable record with Resolved=false and never calls Save; without a record
    /// it returns generation 0/unprovisioned, which cannot enter Watch.
    /// </summary>
    public sealed class KylinIdentityTracker
    {
        private readonly ILoginSessionSource _source;
        private readonly IKylinIdentityStore _store;
        private readonly object _gate = new object();

        public KylinIdentityTracker(ILoginSessionSource source, IKylinIdentityStore store)
        {
            _source = source ?? throw new ArgumentNullException("source");
            _store = store ?? throw new ArgumentNullException("store");
        }

        public KylinIdentity ReadCurrent(string deviceId, string hostname, bool provisioned)
        {
            lock (_gate)
            {
                KylinLoginSession session = null;
                try { session = _source.ReadActiveSession(); }
                catch { session = null; }
                KylinIdentity record = LoadRecord();
                KylinIdentity observed = Observe(session, deviceId, hostname, provisioned);
                if (observed == null)
                {
                    if (record != null)
                    {
                        KylinIdentity paused = record.Clone();
                        paused.Resolved = false;
                        return paused;
                    }
                    return new KylinIdentity
                    {
                        DeviceId = Nfc(deviceId),
                        Hostname = CaseFold(hostname),
                        IdentityGeneration = 0,
                        Provisioned = false,
                        Resolved = false
                    };
                }
                if (record == null)
                {
                    observed.IdentityGeneration = 1;
                    _store.Save(observed);
                    return observed.Clone();
                }
                if (record.SameFenceIdentity(observed))
                {
                    if (record.Provisioned != provisioned)
                    {
                        record.Provisioned = provisioned;
                        _store.Save(record);
                    }
                    record.Resolved = true;
                    return record.Clone();
                }
                if (record.IdentityGeneration == long.MaxValue)
                    throw new InvalidOperationException("identityGeneration exhausted");
                observed.IdentityGeneration = record.IdentityGeneration + 1;
                _store.Save(observed);
                return observed.Clone();
            }
        }

        private KylinIdentity LoadRecord()
        {
            KylinIdentity record = _store.Load();
            if (record == null) return null;
            if (record.IdentityGeneration < 1) throw new InvalidDataException("identityGeneration is invalid");
            record.DeviceId = Nfc(record.DeviceId);
            record.Hostname = CaseFold(record.Hostname);
            record.Username = CaseFold(record.Username);
            record.LoginSessionId = Nfc(record.LoginSessionId);
            record.Resolved = true;
            return record;
        }

        private static KylinIdentity Observe(KylinLoginSession session, string deviceId, string hostname, bool provisioned)
        {
            if (session == null) return null;
            KylinIdentity identity = new KylinIdentity
            {
                DeviceId = Nfc(deviceId),
                Hostname = CaseFold(hostname),
                Provisioned = provisioned,
                Resolved = true
            };
            if (!session.HasActiveSession) return identity;
            identity.Username = CaseFold(session.Username);
            identity.LoginSessionId = Nfc(session.SessionId);
            identity.Uid = session.Uid;
            identity.LoginUid = session.LoginUid;
            if (identity.Username.Length == 0 || identity.LoginSessionId.Length == 0
                || session.LeaderPid <= 0 || session.LoginUid == uint.MaxValue)
                return null;
            return identity;
        }

        private static string Nfc(string value)
        {
            return string.IsNullOrEmpty(value) ? "" : value.Trim().Normalize(NormalizationForm.FormC);
        }

        private static string CaseFold(string value)
        {
            return Nfc(value).ToLowerInvariant().Normalize(NormalizationForm.FormC);
        }
    }
}
