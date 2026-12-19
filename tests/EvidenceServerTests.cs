using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;

internal static class EvidenceServerTests
{
    private static int _passed;
    private static int _failed;
    private static Type ServerType { get { return typeof(NetGuard.Server.Program); } }

    private static MethodInfo RequiredMethod(string name, Type[] signature)
    {
        MethodInfo method = ServerType.GetMethod(name, BindingFlags.NonPublic | BindingFlags.Static, null, signature, null);
        if (method == null) throw new MissingMethodException(ServerType.FullName, name + "(" + string.Join(",", Array.ConvertAll(signature, t => t.Name)) + ")");
        return method;
    }

    private static object ReadStaticMember(string name)
    {
        const BindingFlags flags = BindingFlags.NonPublic | BindingFlags.Static;
        FieldInfo field = ServerType.GetField(name, flags);
        if (field != null) return field.GetValue(null);
        PropertyInfo property = ServerType.GetProperty(name, flags);
        if (property != null) return property.GetValue(null, null);
        throw new MissingMemberException(ServerType.FullName, name);
    }

    private static long EvidenceMaxBytesSetting()
    {
        return Convert.ToInt64(ReadStaticMember("EvidenceMaxBytes"));
    }

    private static int EvidenceRetentionDaysSetting()
    {
        return Convert.ToInt32(ReadStaticMember("EvidenceRetentionDays"));
    }

    private static string UiPoliciesJson
    {
        get { return (string)ReadStaticMember("_uiPoliciesJson"); }
        set
        {
            FieldInfo field = ServerType.GetField("_uiPoliciesJson", BindingFlags.NonPublic | BindingFlags.Static);
            if (field == null) throw new MissingFieldException(ServerType.FullName, "_uiPoliciesJson");
            field.SetValue(null, value);
        }
    }

    private static System.Collections.IList UiPolicyObjects(string json)
    {
        MethodInfo method = RequiredMethod("SplitTopLevelJsonObjects", new Type[] { typeof(string) });
        return (System.Collections.IList)method.Invoke(null, new object[] { json });
    }

    private static string UiPolicyId(string json)
    {
        MethodInfo method = RequiredMethod("ExtractJsonString", new Type[] { typeof(string), typeof(string) });
        return (string)method.Invoke(null, new object[] { json, "id" });
    }

    private static void SaveUiPolicy(string json)
    {
        RequiredMethod("SaveUiPolicies", new Type[] { typeof(string) }).Invoke(null, new object[] { json });
    }

    private static void WriteFixture(string path, int bytes, DateTime lastWriteUtc)
    {
        File.WriteAllBytes(path, new byte[bytes]);
        File.SetLastWriteTimeUtc(path, lastWriteUtc);
        File.WriteAllText(path + ".meta.json", "{\"fixture\":true}", Encoding.UTF8);
        File.SetLastWriteTimeUtc(path + ".meta.json", lastWriteUtc);
    }

    private static void MetadataWriterProducesCompleteSidecar(string root)
    {
        MethodInfo method = RequiredMethod("AppendEvidenceIndexAtPath", new Type[] {
            typeof(string), typeof(string), typeof(string), typeof(string), typeof(string), typeof(int), typeof(string)
        });
        string dir = Path.Combine(root, "metadata");
        Directory.CreateDirectory(dir);
        method.Invoke(null, new object[] { dir, "PC-001__NG-001.png", "PC-001", "10.66.0.1", "clipboard", 1234, "abc123" });
        string text = File.ReadAllText(Path.Combine(dir, "PC-001__NG-001.png.meta.json"), Encoding.UTF8);
        Assert(text.Contains("\"device\":\"PC-001\""), "device missing");
        Assert(text.Contains("\"ip\":\"10.66.0.1\""), "IP missing");
        Assert(text.Contains("\"category\":\"clipboard\""), "category missing");
        Assert(text.Contains("\"bytes\":1234"), "byte count missing");
        Assert(text.Contains("\"sha256\":\"abc123\""), "SHA-256 missing");
        Assert(text.Contains("\"time\":"), "time missing");
        Pass("metadata writer produces complete sidecar");
    }

    private static void UploadMetadataUsesHeartbeatAndCiphertext(string root)
    {
        Type identityType = ServerType.GetNestedType("EndpointIdentity", BindingFlags.NonPublic);
        MethodInfo heartbeat = RequiredMethod("RecordClientHeartbeat", new Type[] { typeof(string), identityType });
        heartbeat.Invoke(null, new object[] {
            "{\"deviceId\":\"PC-001\",\"hostname\":\"PC-001\",\"ip\":\"10.66.0.1\",\"mac\":\"02:00:00:66:00:01\",\"username\":\"evidence.user\",\"status\":\"online\"}", null
        });
        MethodInfo audit = RequiredMethod("AppendAuditEvents", new Type[] { typeof(string), typeof(bool).MakeByRefType() });
        object[] auditArgs = new object[] {
            "[{\"deviceId\":\"PC-001\",\"username\":\"evidence.user\",\"type\":\"shot_archived\",\"shotId\":\"NG-001\",\"detail\":\"source=clipboard\",\"time\":\"2026-11-11 12:00:00\"}]", false
        };
        audit.Invoke(null, auditArgs);

        MethodInfo method = RequiredMethod("AppendEvidenceUploadMetadata", new Type[] {
            typeof(string), typeof(string), typeof(string), typeof(string), typeof(string), typeof(int), typeof(byte[])
        });
        string dir = Path.Combine(root, "upload-metadata");
        Directory.CreateDirectory(dir);
        byte[] encrypted = new byte[] { 1, 2, 3, 4 };
        method.Invoke(null, new object[] { dir, "PC-001__NG-001.png", "PC-001", "NG-001", "192.0.2.1", 1234, encrypted });
        string text = File.ReadAllText(Path.Combine(dir, "PC-001__NG-001.png.meta.json"), Encoding.UTF8);
        Assert(text.Contains("\"id\":\"PC-001__NG-001.png\""), "evidence id missing");
        Assert(text.Contains("\"device\":\"PC-001\""), "device missing");
        Assert(text.Contains("\"ip\":\"10.66.0.1\""), "heartbeat IP was not preferred");
        Assert(text.Contains("\"category\":\"clipboard\""), "category missing");
        Assert(text.Contains("\"bytes\":1234"), "byte count missing");
        string expectedSha;
        using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
            expectedSha = BitConverter.ToString(sha.ComputeHash(encrypted)).Replace("-", "").ToLowerInvariant();
        Assert(text.Contains("\"sha256\":\"" + expectedSha + "\""), "ciphertext SHA-256 missing or plaintext hash used");
        int timeAt = text.IndexOf("\"time\":\"", StringComparison.Ordinal);
        Assert(timeAt >= 0, "timestamp missing");
        string timeText = text.Substring(timeAt + 8, 19);
        DateTime parsed;
        Assert(DateTime.TryParse(timeText, out parsed), "timestamp is not parseable");
        Pass("upload metadata uses heartbeat IP and ciphertext SHA-256");

        method.Invoke(null, new object[] { dir, "PC-OTHER__NG-OTHER.png", "PC-OTHER", "NG-OTHER", "192.0.2.2", 1234, encrypted });
        string fallback = File.ReadAllText(Path.Combine(dir, "PC-OTHER__NG-OTHER.png.meta.json"), Encoding.UTF8);
        Assert(fallback.Contains("\"ip\":\"192.0.2.2\""), "connection IP fallback missing");
        Pass("upload metadata falls back to connection IP");
    }

    private static void RetentionDeletesOnlyExpiredEvidence(string root)
    {
        MethodInfo method = RequiredMethod("TrimEvidenceDir", new Type[] { typeof(string), typeof(long), typeof(int) });
        string dir = Path.Combine(root, "retention");
        Directory.CreateDirectory(dir);
        string oldFile = Path.Combine(dir, "old91.png");
        string recentFile = Path.Combine(dir, "recent89.png");
        WriteFixture(oldFile, 10, DateTime.UtcNow.AddDays(-91));
        WriteFixture(recentFile, 10, DateTime.UtcNow.AddDays(-89));
        method.Invoke(null, new object[] { dir, 1024L * 1024L, 90 });
        Assert(!File.Exists(oldFile), "91-day evidence was not deleted");
        Assert(!File.Exists(oldFile + ".meta.json"), "expired sidecar was not deleted");
        Assert(File.Exists(recentFile), "89-day evidence was deleted incorrectly");
        Assert(File.Exists(recentFile + ".meta.json"), "recent sidecar was deleted incorrectly");
        Pass("retention deletes 91-day evidence and preserves 89-day evidence");
    }

    private static void QuotaStillDeletesOldestFirst(string root)
    {
        MethodInfo method = RequiredMethod("TrimEvidenceDir", new Type[] { typeof(string), typeof(long), typeof(int) });
        string dir = Path.Combine(root, "quota");
        Directory.CreateDirectory(dir);
        string oldFile = Path.Combine(dir, "old.png");
        string newFile = Path.Combine(dir, "new.png");
        WriteFixture(oldFile, 60, DateTime.UtcNow.AddDays(-2));
        WriteFixture(newFile, 60, DateTime.UtcNow.AddDays(-1));
        method.Invoke(null, new object[] { dir, 100L, 90 });
        Assert(!File.Exists(oldFile), "quota did not delete oldest evidence");
        Assert(!File.Exists(oldFile + ".meta.json"), "quota did not delete oldest sidecar");
        Assert(File.Exists(newFile), "quota deleted newer evidence incorrectly");
        Pass("quota still deletes oldest evidence first");
    }

    private static void ConcurrentTrimsDoNotOverdelete(string root)
    {
        MethodInfo method = RequiredMethod("TrimEvidenceDir", new Type[] { typeof(string), typeof(long), typeof(int) });
        for (int round = 0; round < 20; round++)
        {
            string dir = Path.Combine(root, "concurrent-" + round);
            Directory.CreateDirectory(dir);
            for (int i = 0; i < 40; i++)
                WriteFixture(Path.Combine(dir, "shot-" + i.ToString("D2") + ".png"), 60, DateTime.UtcNow.AddDays(-10).AddSeconds(i));
            using (ManualResetEvent start = new ManualResetEvent(false))
            {
                Exception[] errors = new Exception[2];
                Thread[] workers = new Thread[2];
                for (int w = 0; w < workers.Length; w++)
                {
                    int lane = w;
                    workers[w] = new Thread(delegate()
                    {
                        try { start.WaitOne(); method.Invoke(null, new object[] { dir, 39L * 60L, 90 }); }
                        catch (Exception ex) { errors[lane] = ex; }
                    });
                    workers[w].Start();
                }
                start.Set();
                for (int w = 0; w < workers.Length; w++) workers[w].Join();
                if (errors[0] != null) throw errors[0];
                if (errors[1] != null) throw errors[1];
            }
            int remaining = Directory.GetFiles(dir, "*.png").Length;
            Assert(remaining == 39, "concurrent trims deleted " + (40 - remaining) + " files; exactly one was required (round " + round + ")");
            Assert(File.Exists(Path.Combine(dir, "shot-39.png")), "newest evidence was deleted incorrectly");
        }
        Pass("concurrent trims never delete more than quota requires");
    }

    private static void DuplicateUploadRefreshesRetention(string root)
    {
        MethodInfo method = RequiredMethod("WriteEvidencePngAtomically", new Type[] { typeof(string), typeof(byte[]), typeof(string).MakeByRefType() });
        string dir = Path.Combine(root, "duplicate");
        Directory.CreateDirectory(dir);
        string target = Path.Combine(dir, "duplicate.png");
        byte[] png = new byte[] { 1, 2, 3, 4 };
        File.WriteAllBytes(target, png);
        File.SetLastWriteTimeUtc(target, DateTime.UtcNow.AddDays(-91));
        object[] args = new object[] { target, png, null };
        bool saved = (bool)method.Invoke(null, args);
        Assert(saved, "idempotent duplicate upload failed: " + args[2]);
        Assert(File.GetLastWriteTimeUtc(target) > DateTime.UtcNow.AddMinutes(-1), "duplicate upload did not refresh retention timestamp");
        Pass("duplicate upload refreshes retention timestamp");
    }

    private static void ServerEvidenceDefaultsAre20GiBAnd90Days()
    {
        string oldMax = Environment.GetEnvironmentVariable("NG_EVIDENCE_MAX_MB");
        string oldDays = Environment.GetEnvironmentVariable("NG_EVIDENCE_DAYS");
        try
        {
            Environment.SetEnvironmentVariable("NG_EVIDENCE_MAX_MB", null);
            Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", null);
            Assert(EvidenceMaxBytesSetting() == 20480L * 1024L * 1024L,
                "default server evidence quota is not 20480 MB");
            Assert(EvidenceRetentionDaysSetting() == 90,
                "default server evidence retention is not 90 days");
            Pass("server evidence defaults are 20480 MB and 90 days");
        }
        finally
        {
            Environment.SetEnvironmentVariable("NG_EVIDENCE_MAX_MB", oldMax);
            Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", oldDays);
        }
    }

    private static void ServerEvidenceEnvironmentOverridesApply()
    {
        string oldMax = Environment.GetEnvironmentVariable("NG_EVIDENCE_MAX_MB");
        string oldDays = Environment.GetEnvironmentVariable("NG_EVIDENCE_DAYS");
        try
        {
            Environment.SetEnvironmentVariable("NG_EVIDENCE_MAX_MB", "4096");
            Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", "45");
            Assert(EvidenceMaxBytesSetting() == 4096L * 1024L * 1024L,
                "NG_EVIDENCE_MAX_MB override was not applied");
            Assert(EvidenceRetentionDaysSetting() == 45,
                "NG_EVIDENCE_DAYS override was not applied");
            Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", "0");
            Assert(EvidenceRetentionDaysSetting() == 0,
                "NG_EVIDENCE_DAYS=0 was not preserved");
            Assert(EvidenceMaxBytesSetting() == 4096L * 1024L * 1024L,
                "zero retention days changed the server quota");
            Pass("server evidence environment overrides apply dynamically");
        }
        finally
        {
            Environment.SetEnvironmentVariable("NG_EVIDENCE_MAX_MB", oldMax);
            Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", oldDays);
        }
    }

    private static void InvalidServerEvidenceEnvironmentFallsBack()
    {
        string oldMax = Environment.GetEnvironmentVariable("NG_EVIDENCE_MAX_MB");
        string oldDays = Environment.GetEnvironmentVariable("NG_EVIDENCE_DAYS");
        try
        {
            string[] invalidMax = new string[] { "", "abc", "1.5", "0", "-1", "2147483648" };
            for (int i = 0; i < invalidMax.Length; i++)
            {
                Environment.SetEnvironmentVariable("NG_EVIDENCE_MAX_MB", invalidMax[i]);
                Assert(EvidenceMaxBytesSetting() == 20480L * 1024L * 1024L,
                    "invalid NG_EVIDENCE_MAX_MB did not fall back: " + invalidMax[i]);
            }
            Environment.SetEnvironmentVariable("NG_EVIDENCE_MAX_MB", null);
            string[] invalidDays = new string[] { "", "abc", "1.5", "-1", "2147483648" };
            for (int i = 0; i < invalidDays.Length; i++)
            {
                Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", invalidDays[i]);
                Assert(EvidenceRetentionDaysSetting() == 90,
                    "invalid NG_EVIDENCE_DAYS did not fall back: " + invalidDays[i]);
            }
            Pass("invalid server evidence environment values fall back safely");
        }
        finally
        {
            Environment.SetEnvironmentVariable("NG_EVIDENCE_MAX_MB", oldMax);
            Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", oldDays);
        }
    }

    private static void ZeroServerEvidenceDaysDisablesOnlyAgeCleanup(string root)
    {
        string oldDays = Environment.GetEnvironmentVariable("NG_EVIDENCE_DAYS");
        try
        {
            Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", "0");
            int keepDays = EvidenceRetentionDaysSetting();
            Assert(keepDays == 0, "zero-day environment setting was not read");
            MethodInfo method = RequiredMethod("TrimEvidenceDir", new Type[] { typeof(string), typeof(long), typeof(int) });
            string dir = Path.Combine(root, "zero-days");
            Directory.CreateDirectory(dir);
            string oldest = Path.Combine(dir, "oldest.png");
            string newest = Path.Combine(dir, "newest.png");
            WriteFixture(oldest, 60, DateTime.UtcNow.AddDays(-100));
            WriteFixture(newest, 60, DateTime.UtcNow.AddDays(-91));
            method.Invoke(null, new object[] { dir, 100L, keepDays });
            Assert(!File.Exists(oldest), "quota did not remain active when retention days was zero");
            Assert(File.Exists(newest), "days=0 allowed age cleanup to delete expired evidence");
            Assert(File.Exists(newest + ".meta.json"), "days=0 did not preserve the surviving sidecar");
            Pass("zero server evidence days disables age cleanup but preserves quota");
        }
        finally
        {
            Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", oldDays);
        }
    }

    private static void OverRangeServerEvidenceDaysFallBackWithoutSkippingQuota(string root)
    {
        string oldDays = Environment.GetEnvironmentVariable("NG_EVIDENCE_DAYS");
        try
        {
            MethodInfo method = RequiredMethod("TrimEvidenceDir", new Type[] { typeof(string), typeof(long), typeof(int) });
            Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", "3650");
            Assert(EvidenceRetentionDaysSetting() == 3650, "maximum supported retention days was not preserved");
            string[] overRange = new string[] { "3651", "1000000", int.MaxValue.ToString() };
            for (int i = 0; i < overRange.Length; i++)
            {
                Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", overRange[i]);
                int keepDays = EvidenceRetentionDaysSetting();
                Assert(keepDays == 90, "over-range retention days did not fall back to 90: " + overRange[i]);
                string dir = Path.Combine(root, "over-range-days-" + i);
                Directory.CreateDirectory(dir);
                string oldest = Path.Combine(dir, "oldest.png");
                string newest = Path.Combine(dir, "newest.png");
                WriteFixture(oldest, 60, DateTime.UtcNow.AddDays(-2));
                WriteFixture(newest, 60, DateTime.UtcNow.AddDays(-1));
                method.Invoke(null, new object[] { dir, 100L, keepDays });
                Assert(!File.Exists(oldest), "over-range days skipped quota cleanup: " + overRange[i]);
                Assert(!File.Exists(oldest + ".meta.json"), "over-range days left the quota-deleted sidecar: " + overRange[i]);
                Assert(File.Exists(newest), "over-range days deleted newer evidence incorrectly: " + overRange[i]);
                Assert(File.Exists(newest + ".meta.json"), "over-range days deleted the surviving sidecar: " + overRange[i]);
            }
            Pass("over-range server evidence days fall back to 90 and quota still runs");
        }
        finally
        {
            Environment.SetEnvironmentVariable("NG_EVIDENCE_DAYS", oldDays);
        }
    }

    private static void SaveUiPoliciesRejectsEmptyIdPartialRecord()
    {
        string original = UiPoliciesJson;
        try
        {
            UiPoliciesJson = "[{\"id\":\"pol-existing\",\"name\":\"existing\"}]";
            SaveUiPolicy("{\"name\":\"partial\",\"shot_vault\":\"on\"}");
            string saved = UiPoliciesJson;
            System.Collections.IList policies = UiPolicyObjects(saved);
            Assert(policies.Count == 1, "empty-id partial policy created a record");
            Assert(UiPolicyId((string)policies[0]) == "pol-existing", "valid policy was lost while rejecting partial policy");
            Assert(!saved.Contains("\"name\":\"partial\""), "partial policy content was persisted");
            Pass("SaveUiPolicies never creates an empty-id partial record");
        }
        finally { UiPoliciesJson = original; }
    }

    private static void SaveUiPoliciesRemovesHistoricalEmptyIds()
    {
        string original = UiPoliciesJson;
        try
        {
            UiPoliciesJson = "[{\"name\":\"legacy-no-id\"},{\"id\":\"\",\"name\":\"legacy-empty\"},{\"id\":\"pol-existing\",\"name\":\"existing\"}]";
            SaveUiPolicy("{\"id\":\"\",\"name\":\"partial\"}");
            System.Collections.IList policies = UiPolicyObjects(UiPoliciesJson);
            Assert(policies.Count == 1, "historical empty-id policies were not removed");
            for (int i = 0; i < policies.Count; i++)
                Assert(!string.IsNullOrEmpty(UiPolicyId((string)policies[i])), "an empty-id policy remains");
            Assert(UiPolicyId((string)policies[0]) == "pol-existing", "nonempty policy was removed during empty-id cleanup");
            Pass("SaveUiPolicies removes historical empty-id records");
        }
        finally { UiPoliciesJson = original; }
    }

    private static void SaveUiPoliciesStillUpsertsFullPoliciesById()
    {
        string original = UiPoliciesJson;
        try
        {
            UiPoliciesJson = "[{\"id\":\"pol-a\",\"name\":\"old\",\"shot_vault_max_mb\":512},{\"id\":\"pol-b\",\"name\":\"keep\"}]";
            SaveUiPolicy("{\"id\":\"pol-a\",\"name\":\"updated\",\"shot_vault\":\"on\",\"shot_vault_max_mb\":1024,\"shot_vault_days\":30}");
            System.Collections.IList policies = UiPolicyObjects(UiPoliciesJson);
            Assert(policies.Count == 2, "nonempty-id upsert added a duplicate or lost a policy");
            string updated = null;
            bool otherPreserved = false;
            for (int i = 0; i < policies.Count; i++)
            {
                string policy = (string)policies[i];
                if (UiPolicyId(policy) == "pol-a") updated = policy;
                if (UiPolicyId(policy) == "pol-b" && policy.Contains("\"name\":\"keep\"")) otherPreserved = true;
            }
            Assert(updated != null, "nonempty-id policy was not upserted");
            Assert(updated.Contains("\"name\":\"updated\""), "existing policy content was not replaced");
            Assert(updated.Contains("\"shot_vault\":\"on\""), "full shot_vault policy was not preserved");
            Assert(updated.Contains("\"shot_vault_max_mb\":1024"), "full shot_vault_max_mb policy was not preserved");
            Assert(updated.Contains("\"shot_vault_days\":30"), "full shot_vault_days policy was not preserved");
            Assert(otherPreserved, "unrelated nonempty-id policy was changed");
            Pass("SaveUiPolicies still upserts full policies by nonempty id");
        }
        finally { UiPoliciesJson = original; }
    }

    private static void Run(Action test)
    {
        try { test(); }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine("FAIL " + ex.GetType().Name + ": " + ex.Message);
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    internal static void Pass(string name)
    {
        _passed++;
        Console.WriteLine("PASS " + name);
    }

    private static object SchemaReadStaticField(string name)
    {
        FieldInfo field = ServerType.GetField(name, BindingFlags.NonPublic | BindingFlags.Static);
        if (field == null) throw new MissingFieldException(ServerType.FullName, name);
        return field.GetValue(null);
    }

    private static string SchemaUiPoliciesJson
    {
        get { return (string)SchemaReadStaticField("_uiPoliciesJson"); }
        set { WriteStaticField("_uiPoliciesJson", value); }
    }

    private static System.Collections.IList SchemaUiPolicyObjects(string json)
    {
        return (System.Collections.IList)RequiredMethod("SplitTopLevelJsonObjects", new Type[] { typeof(string) })
            .Invoke(null, new object[] { json });
    }

    private static void SchemaSaveUiPolicy(string json)
    {
        RequiredMethod("SaveUiPolicies", new Type[] { typeof(string) }).Invoke(null, new object[] { json });
    }

    private static string FlatPolicy(string policyJson, string currentFlat)
    {
        return (string)RequiredMethod("BuildFlatConfigFromPolicy", new Type[] { typeof(string), typeof(string) })
            .Invoke(null, new object[] { policyJson, currentFlat });
    }

    private static string PolicyKv(string json)
    {
        return (string)RequiredMethod("BuildPolicyKvText", new Type[] { typeof(string) })
            .Invoke(null, new object[] { json });
    }

    private static string PolicyValue(string json, string key)
    {
        return (string)RequiredMethod("ExtractJsonVal", new Type[] { typeof(string), typeof(string) })
            .Invoke(null, new object[] { json, key });
    }

    private static int Occurrences(string text, string token)
    {
        int count = 0;
        int at = 0;
        while (true)
        {
            at = text.IndexOf(token, at, StringComparison.Ordinal);
            if (at < 0) return count;
            count++;
            at += token.Length;
        }
    }

    private static int KvLineCount(string kv, string prefix)
    {
        int count = 0;
        string[] lines = kv.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
            if (lines[i].StartsWith(prefix, StringComparison.Ordinal)) count++;
        return count;
    }

    private static bool HasKvLine(string kv, string expected)
    {
        string[] lines = kv.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
            if (string.Equals(lines[i], expected, StringComparison.Ordinal)) return true;
        return false;
    }

    private static void AssertSingleCanonicalFields(string flat, string kv)
    {
        string[] flatKeys = new string[] {
            "watermarkRefreshMs", "wmOutline", "wmOutlineWidth", "wmOutlineColorRgb", "wmOutlineAlpha", "fontFamily",
            "adaptiveScope", "adaptivePerf"
        };
        string[] kvKeys = new string[] {
            "watermark_refresh_ms=", "wm_outline=", "wm_outline_width=", "wm_outline_color_rgb=", "wm_outline_alpha=", "font_family=",
            "adaptive_scope=", "adaptive_perf="
        };
        for (int i = 0; i < flatKeys.Length; i++)
            Assert(Occurrences(flat, "\"" + flatKeys[i] + "\"") == 1,
                "canonical flat key is missing or duplicated: " + flatKeys[i]);
        for (int i = 0; i < kvKeys.Length; i++)
            Assert(KvLineCount(kv, kvKeys[i]) == 1,
                "canonical KV key is missing or duplicated: " + kvKeys[i]);
        Assert(Occurrences(flat, "adaptivePerMonitor") == 0 && Occurrences(kv, "adaptivePerMonitor") == 0,
            "forbidden adaptivePerMonitor alias reached canonical output");
        Assert(Occurrences(flat, "fontColor") == 0 && Occurrences(kv, "fontColor") == 0,
            "forbidden fontColor alias reached canonical output");
    }

    private static void AssertPolicyValue(string flat, string key, string expected)
    {
        string actual = PolicyValue(flat, key);
        Assert(actual == expected, key + " expected " + expected + " but was " + actual);
    }

    private static void WriteStaticField(string name, object value)
    {
        FieldInfo field = ServerType.GetField(name, BindingFlags.NonPublic | BindingFlags.Static);
        if (field == null) throw new MissingFieldException(ServerType.FullName, name);
        field.SetValue(null, value);
    }

    private static void Schema_LegacyPolicyReceivesOnlyApprovedDefaults()
    {
        string flat = FlatPolicy("{}", "{}");
        AssertPolicyValue(flat, "watermarkRefreshMs", "1000");
        AssertPolicyValue(flat, "wmOutline", "false");
        AssertPolicyValue(flat, "wmOutlineWidth", "0");
        AssertPolicyValue(flat, "wmOutlineColorRgb", "");
        AssertPolicyValue(flat, "wmOutlineAlpha", "0");
        AssertPolicyValue(flat, "fontFamily", "Microsoft YaHei");
        AssertSingleCanonicalFields(flat, PolicyKv(flat));
        Pass("Schema_LegacyPolicyReceivesOnlyApprovedDefaults");
    }

    private static void Schema_GlobalRangesAndWhitespaceAreCanonical()
    {
        string low = FlatPolicy("{\"watermarkRefreshMs\":999,\"wmOutlineWidth\":-1,\"wmOutlineAlpha\":-1,\"wmOutlineColorRgb\":\" 1, 2 , 3 \"}", "{}");
        AssertPolicyValue(low, "watermarkRefreshMs", "1000");
        AssertPolicyValue(low, "wmOutlineWidth", "0");
        AssertPolicyValue(low, "wmOutlineAlpha", "0");
        AssertPolicyValue(low, "wmOutlineColorRgb", "1,2,3");
        AssertSingleCanonicalFields(low, PolicyKv(low));

        string high = FlatPolicy("{\"watermarkRefreshMs\":60001,\"wmOutlineWidth\":99,\"wmOutlineAlpha\":999}", "{}");
        AssertPolicyValue(high, "watermarkRefreshMs", "60000");
        AssertPolicyValue(high, "wmOutlineWidth", "8");
        AssertPolicyValue(high, "wmOutlineAlpha", "255");
        AssertSingleCanonicalFields(high, PolicyKv(high));
        Pass("Schema_GlobalRangesAndWhitespaceAreCanonical");
    }

    private static void Schema_MalformedGlobalNewFieldsDefaultIndependently()
    {
        string malformed = FlatPolicy("{\"watermarkRefreshMs\":\"bad\",\"wmOutlineWidth\":\"bad\",\"wmOutlineColorRgb\":\"1.5,2,3\",\"wmOutlineAlpha\":255}", "{}");
        AssertPolicyValue(malformed, "watermarkRefreshMs", "1000");
        AssertPolicyValue(malformed, "wmOutlineWidth", "0");
        AssertPolicyValue(malformed, "wmOutlineColorRgb", "");
        AssertPolicyValue(malformed, "wmOutlineAlpha", "255");
        AssertSingleCanonicalFields(malformed, PolicyKv(malformed));

        string validSurvives = FlatPolicy("{\"watermarkRefreshMs\":5000,\"wmOutlineWidth\":\"bad\",\"wmOutlineColorRgb\":\"256,2,3\",\"wmOutlineAlpha\":255}", "{}");
        AssertPolicyValue(validSurvives, "watermarkRefreshMs", "5000");
        AssertPolicyValue(validSurvives, "wmOutlineWidth", "0");
        AssertPolicyValue(validSurvives, "wmOutlineColorRgb", "");
        AssertPolicyValue(validSurvives, "wmOutlineAlpha", "255");
        AssertSingleCanonicalFields(validSurvives, PolicyKv(validSurvives));

        string nonFinite = FlatPolicy("{\"watermarkRefreshMs\":\"NaN\",\"wmOutlineWidth\":\"Infinity\",\"wmOutlineAlpha\":\"-Infinity\"}", "{}");
        AssertPolicyValue(nonFinite, "watermarkRefreshMs", "1000");
        AssertPolicyValue(nonFinite, "wmOutlineWidth", "0");
        AssertPolicyValue(nonFinite, "wmOutlineAlpha", "0");
        AssertSingleCanonicalFields(nonFinite, PolicyKv(nonFinite));
        Pass("Schema_MalformedGlobalNewFieldsDefaultIndependently");
    }

    private static void Schema_NestedFieldPrecedesFlatField()
    {
        string flat = FlatPolicy("{\"visibleWatermark\":{\"wmOutlineWidth\":8},\"wmOutlineWidth\":2}", "{}");
        AssertPolicyValue(flat, "wmOutlineWidth", "8");
        AssertSingleCanonicalFields(flat, PolicyKv(flat));
        Pass("Schema_NestedFieldPrecedesFlatField");
    }

    private static void Schema_CustomUnicodeFontRoundTripsVerbatim()
    {
        string original = SchemaUiPoliciesJson;
        const string raw = "{\"id\":\"pol-schema-font\",\"fontSize\":23,\"opacity\":0.2,\"visibleWatermark\":{\"fontFamily\":\"自定义 Contoso Font\",\"wmOutlineColorRgb\":\"\"}}";
        try
        {
            SchemaUiPoliciesJson = "[]";
            SchemaSaveUiPolicy(raw);
            SchemaUiPoliciesJson = "[]";
            RequiredMethod("LoadUiPolicies", Type.EmptyTypes).Invoke(null, null);
            System.Collections.IList loaded = SchemaUiPolicyObjects(SchemaUiPoliciesJson);
            Assert(loaded.Count == 1, "raw custom-font policy did not survive save/reload");
            string reloaded = (string)loaded[0];
            Assert(reloaded == raw, "raw save rewrote custom font, empty color, fontSize, or opacity");
            Assert(Occurrences(reloaded, "\"fontSize\":23") == 1 && Occurrences(reloaded, "\"opacity\":0.2") == 1,
                "legacy fontSize/opacity raw values were migrated");

            string flat = FlatPolicy(reloaded, "{}");
            AssertPolicyValue(flat, "fontFamily", "自定义 Contoso Font");
            AssertPolicyValue(flat, "wmOutlineColorRgb", "");
            AssertPolicyValue(flat, "fontSize", "23");
            AssertPolicyValue(flat, "opacity", "51");
            string kv = PolicyKv(flat);
            Assert(HasKvLine(kv, "font_family=自定义 Contoso Font"), "custom Unicode font did not reach KV verbatim");
            Assert(HasKvLine(kv, "wm_outline_color_rgb="), "empty outline color was not preserved in KV");
            AssertSingleCanonicalFields(flat, kv);
            Pass("Schema_CustomUnicodeFontRoundTripsVerbatim");
        }
        finally { SchemaUiPoliciesJson = original; }
    }

    private static void Schema_ForbiddenAliasesAreIgnored()
    {
        string flat = FlatPolicy("{\"visibleWatermark\":{\"adaptivePerMonitor\":false,\"fontColor\":\"1,2,3\"},\"adaptivePerMonitor\":false,\"fontColor\":\"4,5,6\",\"adaptiveColor\":true,\"colorRgb\":\"9,8,7\",\"watermarkRefreshMs\":5000}", "{}");
        AssertPolicyValue(flat, "adaptiveColor", "true");
        AssertPolicyValue(flat, "colorRgb", "9,8,7");
        AssertPolicyValue(flat, "watermarkRefreshMs", "5000");
        AssertSingleCanonicalFields(flat, PolicyKv(flat));
        Pass("Schema_ForbiddenAliasesAreIgnored");
    }

    // Task 4: adaptiveScope=local|global / adaptivePerf=fast|smart|eco are canonical policy
    // fields. Every projection carries the canonical local/smart defaults (a legacy raw
    // policy missing the keys never projects an empty string), every valid enum value
    // round-trips through the flat and KV projections, and malformed values default
    // independently.
    private static void Schema_AdaptiveScopePerfCanonicalDefaultsAndProjections()
    {
        string flat = FlatPolicy("{}", "{}");
        AssertPolicyValue(flat, "adaptiveScope", "local");
        AssertPolicyValue(flat, "adaptivePerf", "smart");
        string kv = PolicyKv(flat);
        Assert(HasKvLine(kv, "adaptive_scope=local"), "the canonical KV lost adaptive_scope=local");
        Assert(HasKvLine(kv, "adaptive_perf=smart"), "the canonical KV lost adaptive_perf=smart");
        AssertSingleCanonicalFields(flat, kv);

        // BuildPolicyKvText emits the canonical defaults even for raw legacy JSON that
        // misses both keys - it never forwards a missing value.
        string legacyRaw = "{\"template\":\"Legacy\",\"dept\":\"D\",\"opacity\":22,\"fontSize\":13}";
        string legacyKv = PolicyKv(legacyRaw);
        Assert(HasKvLine(legacyKv, "adaptive_scope=local"),
            "the legacy raw KV did not emit the adaptive_scope default");
        Assert(HasKvLine(legacyKv, "adaptive_perf=smart"),
            "the legacy raw KV did not emit the adaptive_perf default");

        // Every valid enum value round-trips through flat and KV.
        string[] scopeValues = new string[] { "local", "global" };
        for (int i = 0; i < scopeValues.Length; i++)
        {
            string scopeFlat = FlatPolicy("{\"adaptiveScope\":\"" + scopeValues[i] + "\"}", "{}");
            AssertPolicyValue(scopeFlat, "adaptiveScope", scopeValues[i]);
            AssertPolicyValue(scopeFlat, "adaptivePerf", "smart");
            string scopeKv = PolicyKv(scopeFlat);
            Assert(HasKvLine(scopeKv, "adaptive_scope=" + scopeValues[i]),
                "adaptiveScope " + scopeValues[i] + " did not reach the KV");
            Assert(HasKvLine(scopeKv, "adaptive_perf=smart"),
                "an adaptiveScope-only change leaked into the adaptive_perf KV line");
        }
        string[] perfValues = new string[] { "fast", "smart", "eco" };
        for (int i = 0; i < perfValues.Length; i++)
        {
            string perfFlat = FlatPolicy("{\"adaptivePerf\":\"" + perfValues[i] + "\"}", "{}");
            AssertPolicyValue(perfFlat, "adaptivePerf", perfValues[i]);
            AssertPolicyValue(perfFlat, "adaptiveScope", "local");
            string perfKv = PolicyKv(perfFlat);
            Assert(HasKvLine(perfKv, "adaptive_perf=" + perfValues[i]),
                "adaptivePerf " + perfValues[i] + " did not reach the KV");
            Assert(HasKvLine(perfKv, "adaptive_scope=local"),
                "an adaptivePerf-only change leaked into the adaptive_scope KV line");
        }

        // Malformed global values default independently.
        string malformed = FlatPolicy("{\"adaptiveScope\":\"region\",\"adaptivePerf\":\"turbo\"}", "{}");
        AssertPolicyValue(malformed, "adaptiveScope", "local");
        AssertPolicyValue(malformed, "adaptivePerf", "smart");
        AssertSingleCanonicalFields(malformed, PolicyKv(malformed));
        string halfValid = FlatPolicy("{\"adaptiveScope\":\"global\",\"adaptivePerf\":\"turbo\"}", "{}");
        AssertPolicyValue(halfValid, "adaptiveScope", "global");
        AssertPolicyValue(halfValid, "adaptivePerf", "smart");

        // BuildEffectiveFlat: enum-specific override -> base -> local/smart handling, so
        // legacy missing keys never become empty strings and malformed overrides inherit.
        string effDefaults = Task6Effective("{}", "{}");
        AssertPolicyValue(effDefaults, "adaptiveScope", "local");
        AssertPolicyValue(effDefaults, "adaptivePerf", "smart");
        string effBase = Task6Effective("{}", "{\"adaptiveScope\":\"global\",\"adaptivePerf\":\"eco\"}");
        AssertPolicyValue(effBase, "adaptiveScope", "global");
        AssertPolicyValue(effBase, "adaptivePerf", "eco");
        string effOverride = Task6Effective("{\"adaptiveScope\":\"local\"}", "{\"adaptiveScope\":\"global\",\"adaptivePerf\":\"eco\"}");
        AssertPolicyValue(effOverride, "adaptiveScope", "local");
        AssertPolicyValue(effOverride, "adaptivePerf", "eco");
        string effMalformed = Task6Effective("{\"adaptiveScope\":\"region\",\"adaptivePerf\":\"rapid\"}", "{\"adaptiveScope\":\"global\",\"adaptivePerf\":\"eco\"}");
        AssertPolicyValue(effMalformed, "adaptiveScope", "global");
        AssertPolicyValue(effMalformed, "adaptivePerf", "eco");
        Pass("Schema_AdaptiveScopePerfCanonicalDefaultsAndProjections");
    }

    // Task 4: targeted adaptive overrides keep the sparse three-state semantics (absent
    // inherits, malformed retains only its own previous valid override), a historical
    // full-flat diff never emits empty enum values, and every adaptive key changes the
    // effective hash / heartbeat / KV caches on its own.
    private static void Targeted_AdaptiveScopePerfOverrideInheritAndHashPerKey()
    {
        Task6ServerState state = Task6ServerState.Capture();
        try
        {
            string global = FlatPolicy("{}", "{}");
            state.Begin(global);
            AssertPolicyValue(global, "adaptiveScope", "local");
            AssertPolicyValue(global, "adaptivePerf", "smart");

            // Sparse targeted override: present scope only; absent perf inherits.
            string scopeOnly = Task6TargetedOverride("{\"adaptiveScope\":\"global\"}", global, "{}");
            Assert(Task6HasField(scopeOnly, "adaptiveScope"), "the scope-only override lost its present field");
            Assert(!Task6HasField(scopeOnly, "adaptivePerf"), "the absent adaptivePerf became an override");
            string effScopeOnly = Task6Effective(scopeOnly, global);
            AssertPolicyValue(effScopeOnly, "adaptiveScope", "global");
            AssertPolicyValue(effScopeOnly, "adaptivePerf", "smart");

            // A later absence drops the previous scope override (sparse three-state).
            string perfOnly = Task6TargetedOverride("{\"adaptivePerf\":\"eco\"}", global, scopeOnly);
            Assert(!Task6HasField(perfOnly, "adaptiveScope"),
                "a later adaptiveScope absence retained the stale scope override");
            string effPerfOnly = Task6Effective(perfOnly, global);
            AssertPolicyValue(effPerfOnly, "adaptiveScope", "local");
            AssertPolicyValue(effPerfOnly, "adaptivePerf", "eco");

            // Malformed present values retain only their own previous valid override,
            // or inherit when none exists.
            string malformedNoPrevious = Task6TargetedOverride("{\"adaptiveScope\":\"region\"}", global, "{}");
            Assert(!Task6HasField(malformedNoPrevious, "adaptiveScope"),
                "a malformed scope without a previous value became a default override");
            AssertPolicyValue(Task6Effective(malformedNoPrevious, global), "adaptiveScope", "local");
            string malformedWithPrevious = Task6TargetedOverride("{\"adaptiveScope\":\"region\"}", global, scopeOnly);
            AssertPolicyValue(malformedWithPrevious, "adaptiveScope", "global");
            AssertPolicyValue(Task6Effective(malformedWithPrevious, global), "adaptiveScope", "global");
            string malformedPerfKeeps = Task6TargetedOverride("{\"adaptivePerf\":\"turbo\"}", global, perfOnly);
            AssertPolicyValue(malformedPerfKeeps, "adaptivePerf", "eco");

            // A historical full-flat diff never emits empty enum values: a legacy full
            // flat without the keys inherits instead of emitting "".
            string legacyFullFlat = "{\"template\":\"Legacy Full\",\"opacity\":200,\"adaptiveColor\":true}";
            string historicalOverride = (string)RequiredMethod("BuildOverrideFlat", new Type[] {
                typeof(string), typeof(string)
            }).Invoke(null, new object[] { legacyFullFlat, global });
            Assert(!Task6HasField(historicalOverride, "adaptiveScope"),
                "the historical full-flat diff emitted an empty adaptiveScope override");
            Assert(!Task6HasField(historicalOverride, "adaptivePerf"),
                "the historical full-flat diff emitted an empty adaptivePerf override");
            string effHistorical = Task6Effective(historicalOverride, global);
            AssertPolicyValue(effHistorical, "adaptiveScope", "local");
            AssertPolicyValue(effHistorical, "adaptivePerf", "smart");

            // Every adaptive key changes the effective hash and the KV / heartbeat caches.
            SchemaUiPoliciesJson = "[]";
            Task6Upsert("pol-adaptive-hash", "{\"adaptiveScope\":\"global\"}");
            object scopeChanged = Task6OnlyTargetedPolicy();
            string hashScope = Task6TargetedText(scopeChanged, "Hash");
            string kvScope = Task6TargetedText(scopeChanged, "KvBytes");
            Assert(HasKvLine(kvScope, "adaptive_scope=global"), "the targeted KV lost the adaptive_scope override");
            Assert(HasKvLine(kvScope, "adaptive_perf=smart"), "the targeted KV lost the inherited adaptive_perf");
            Task6Upsert("pol-adaptive-hash", "{\"adaptivePerf\":\"eco\"}");
            object perfChanged = Task6OnlyTargetedPolicy();
            string hashPerf = Task6TargetedText(perfChanged, "Hash");
            Assert(hashPerf != hashScope, "an adaptivePerf-only change did not change the effective hash");
            Assert(PolicyValue(Task6TargetedText(perfChanged, "FlatBytes"), "policyHash") == hashPerf,
                "the heartbeat cache kept a stale effective hash after the adaptivePerf change");
            Task6Upsert("pol-adaptive-hash", "{\"adaptiveScope\":\"local\"}");
            object backChanged = Task6OnlyTargetedPolicy();
            string hashBack = Task6TargetedText(backChanged, "Hash");
            Assert(hashBack != hashPerf, "an adaptiveScope-only change did not change the effective hash");

            // Targeted propagation: a global change recomputes the targeted effective
            // through the normal inheritance (absent keys follow the new global).
            WriteStaticField("_currentConfigJson", FlatPolicy("{\"adaptiveScope\":\"global\"}", "{}"));
            RequiredMethod("RecomputeTargetedEffective", new Type[] { Task6TargetedType() })
                .Invoke(null, new object[] { backChanged });
            string recomputed = Task6TargetedText(backChanged, "FlatBytes");
            AssertPolicyValue(recomputed, "adaptiveScope", "local");
            AssertPolicyValue(recomputed, "adaptivePerf", "smart");
            Pass("Targeted_AdaptiveScopePerfOverrideInheritAndHashPerKey");
        }
        finally { state.Restore(); }
    }

    private static void Schema_KvEmitsAllFieldsAndExplicitEmptyOutlineReset()
    {
        object oldCurrent = SchemaReadStaticField("_currentConfigJson");
        object oldJsonBytes = SchemaReadStaticField("_cachedConfigBytes");
        object oldKvBytes = SchemaReadStaticField("_globalKvBytes");
        try
        {
            string flat = FlatPolicy("{\"visibleWatermark\":{\"watermarkRefreshMs\":60000,\"wmOutline\":true,\"wmOutlineWidth\":8,\"wmOutlineColorRgb\":\"\",\"wmOutlineAlpha\":255,\"fontFamily\":\"自定义 Contoso Font\"}}", "{\"wmOutlineColorRgb\":\"9,8,7\",\"fontFamily\":\"Current Font\"}");
            AssertPolicyValue(flat, "watermarkRefreshMs", "60000");
            AssertPolicyValue(flat, "wmOutline", "true");
            AssertPolicyValue(flat, "wmOutlineWidth", "8");
            AssertPolicyValue(flat, "wmOutlineColorRgb", "");
            AssertPolicyValue(flat, "wmOutlineAlpha", "255");
            AssertPolicyValue(flat, "fontFamily", "自定义 Contoso Font");

            WriteStaticField("_currentConfigJson", flat);
            RequiredMethod("RebuildResponseCache", Type.EmptyTypes).Invoke(null, null);
            string cachedJson = Encoding.UTF8.GetString((byte[])SchemaReadStaticField("_cachedConfigBytes"));
            string cachedKv = Encoding.UTF8.GetString((byte[])SchemaReadStaticField("_globalKvBytes"));
            Assert(HasKvLine(cachedKv, "watermark_refresh_ms=60000"), "cached KV refresh missing");
            Assert(HasKvLine(cachedKv, "wm_outline=1"), "cached KV outline flag missing");
            Assert(HasKvLine(cachedKv, "wm_outline_width=8"), "cached KV outline width missing");
            Assert(HasKvLine(cachedKv, "wm_outline_alpha=255"), "cached KV outline alpha missing");
            Assert(HasKvLine(cachedKv, "font_family=自定义 Contoso Font"), "cached KV font missing");
            Assert(HasKvLine(cachedKv, "wm_outline_color_rgb="), "explicit empty outline reset missing from cached KV");
            AssertSingleCanonicalFields(cachedJson, cachedKv);
            Pass("Schema_KvEmitsAllFieldsAndExplicitEmptyOutlineReset");
        }
        finally
        {
            WriteStaticField("_currentConfigJson", oldCurrent);
            WriteStaticField("_cachedConfigBytes", oldJsonBytes);
            WriteStaticField("_globalKvBytes", oldKvBytes);
        }
    }

    private static string Task6TargetedOverride(string policyJson, string currentFlat, string previousOverride)
    {
        return (string)RequiredMethod("BuildTargetedOverrideFromPolicy", new Type[] {
            typeof(string), typeof(string), typeof(string)
        }).Invoke(null, new object[] { policyJson, currentFlat, previousOverride });
    }

    private static string Task6Effective(string overrideJson, string currentFlat)
    {
        return (string)RequiredMethod("BuildEffectiveFlat", new Type[] { typeof(string), typeof(string) })
            .Invoke(null, new object[] { overrideJson, currentFlat });
    }

    private static bool Task6HasField(string json, string key)
    {
        return (bool)RequiredMethod("HasJsonField", new Type[] { typeof(string), typeof(string) })
            .Invoke(null, new object[] { json, key });
    }

    private static string Task6Policy(string refresh, string outline, string width,
        string color, string alpha, string font)
    {
        return "{\"visibleWatermark\":{\"watermarkRefreshMs\":" + refresh +
            ",\"wmOutline\":" + outline + ",\"wmOutlineWidth\":" + width +
            ",\"wmOutlineColorRgb\":\"" + color + "\",\"wmOutlineAlpha\":" + alpha +
            ",\"fontFamily\":\"" + font + "\"}}";
    }

    private static void Task6AssertSmart(string flat, string[] expected, string context)
    {
        string[] keys = new string[] {
            "watermarkRefreshMs", "wmOutline", "wmOutlineWidth",
            "wmOutlineColorRgb", "wmOutlineAlpha", "fontFamily"
        };
        for (int i = 0; i < keys.Length; i++)
            AssertPolicyValue(flat, keys[i], expected[i]);
        Assert(Occurrences(flat, "adaptivePerMonitor") == 0 && Occurrences(flat, "fontColor") == 0,
            context + ": forbidden alias reached flat output");
    }

    private static void Task6AssertSmartKv(string kv, string[] expected, string context)
    {
        string[] lines = new string[] {
            "watermark_refresh_ms=" + expected[0],
            "wm_outline=" + (expected[1] == "true" ? "1" : "0"),
            "wm_outline_width=" + expected[2],
            "wm_outline_color_rgb=" + expected[3],
            "wm_outline_alpha=" + expected[4],
            "font_family=" + expected[5]
        };
        for (int i = 0; i < lines.Length; i++)
            Assert(HasKvLine(kv, lines[i]), context + ": missing KV line " + lines[i]);
        Assert(Occurrences(kv, "adaptivePerMonitor") == 0 && Occurrences(kv, "fontColor") == 0,
            context + ": forbidden alias reached KV output");
    }

    private static Type Task6TargetedType()
    {
        Type type = ServerType.GetNestedType("TargetedPolicy", BindingFlags.NonPublic);
        if (type == null) throw new MissingMemberException(ServerType.FullName, "TargetedPolicy");
        return type;
    }

    private static System.Collections.IList Task6NewTargetedList()
    {
        Type listType = typeof(System.Collections.Generic.List<>).MakeGenericType(Task6TargetedType());
        return (System.Collections.IList)Activator.CreateInstance(listType);
    }

    private static object Task6OnlyTargetedPolicy()
    {
        System.Collections.IList policies = (System.Collections.IList)SchemaReadStaticField("_targetedPolicies");
        Assert(policies.Count == 1, "expected exactly one targeted policy but found " + policies.Count);
        return policies[0];
    }

    private static object Task6TargetedMember(object policy, string name)
    {
        FieldInfo field = Task6TargetedType().GetField(name, BindingFlags.Instance | BindingFlags.Public);
        if (field == null) throw new MissingFieldException(Task6TargetedType().FullName, name);
        return field.GetValue(policy);
    }

    private static string Task6TargetedText(object policy, string name)
    {
        object value = Task6TargetedMember(policy, name);
        if (value is byte[]) return Encoding.UTF8.GetString((byte[])value);
        return (string)value;
    }

    private static void Task6Upsert(string id, string policyJson)
    {
        RequiredMethod("UpsertTargetedPolicyFromPolicy", new Type[] {
            typeof(string), typeof(string), typeof(string), typeof(string)
        }).Invoke(null, new object[] { id, "Task 6", "device-task6", policyJson });
    }

    private sealed class Task6ServerState
    {
        public object Current;
        public object CachedJson;
        public object CachedKv;
        public object Policies;
        public object PolicyHash;
        public object PolicyUpdatedAt;
        public object UiPolicies;
        public int Rev;
        public int PolicyDataVersion;
        public int RegistryDataVersion;
        public bool RegistryDirty;

        public static Task6ServerState Capture()
        {
            Task6ServerState state = new Task6ServerState();
            state.Current = SchemaReadStaticField("_currentConfigJson");
            state.CachedJson = SchemaReadStaticField("_cachedConfigBytes");
            state.CachedKv = SchemaReadStaticField("_globalKvBytes");
            state.Policies = SchemaReadStaticField("_targetedPolicies");
            state.PolicyHash = SchemaReadStaticField("_policyHash");
            state.PolicyUpdatedAt = SchemaReadStaticField("_policyUpdatedAt");
            state.UiPolicies = SchemaReadStaticField("_uiPoliciesJson");
            state.Rev = (int)SchemaReadStaticField("_policyRev");
            state.PolicyDataVersion = (int)SchemaReadStaticField("_policyDataVersion");
            state.RegistryDataVersion = (int)SchemaReadStaticField("_registryDataVersion");
            state.RegistryDirty = (bool)SchemaReadStaticField("_registryDirty");
            return state;
        }

        public void Begin(string currentFlat)
        {
            WriteStaticField("_currentConfigJson", currentFlat);
            WriteStaticField("_cachedConfigBytes", new byte[0]);
            WriteStaticField("_globalKvBytes", null);
            WriteStaticField("_targetedPolicies", Task6NewTargetedList());
            WriteStaticField("_policyRev", 0);
            WriteStaticField("_policyHash", "");
            WriteStaticField("_policyUpdatedAt", "");
            RequiredMethod("RebuildResponseCache", Type.EmptyTypes).Invoke(null, null);
        }

        public void Restore()
        {
            WriteStaticField("_currentConfigJson", Current);
            WriteStaticField("_cachedConfigBytes", CachedJson);
            WriteStaticField("_globalKvBytes", CachedKv);
            WriteStaticField("_targetedPolicies", Policies);
            WriteStaticField("_policyHash", PolicyHash);
            WriteStaticField("_policyUpdatedAt", PolicyUpdatedAt);
            WriteStaticField("_uiPoliciesJson", UiPolicies);
            WriteStaticField("_policyRev", Rev);
            WriteStaticField("_policyDataVersion", PolicyDataVersion);
            WriteStaticField("_registryDataVersion", RegistryDataVersion);
            WriteStaticField("_registryDirty", RegistryDirty);
        }
    }

    private static void Targeted_SparseAbsentMalformedAndValidFieldsAreIndependent()
    {
        string global = FlatPolicy(Task6Policy("5000", "false", "2", "1,2,3", "40", "Global Font"), "{}");
        string widthOnly = Task6TargetedOverride("{\"visibleWatermark\":{\"wmOutlineWidth\":8}}", global, "{}");
        Assert(Task6HasField(widthOnly, "wmOutlineWidth"), "width-only override lost its present field");
        string[] inherited = new string[] {
            "watermarkRefreshMs", "wmOutline", "wmOutlineColorRgb", "wmOutlineAlpha", "fontFamily"
        };
        for (int i = 0; i < inherited.Length; i++)
            Assert(!Task6HasField(widthOnly, inherited[i]), "absent field became an override: " + inherited[i]);
        Task6AssertSmart(Task6Effective(widthOnly, global), new string[] {
            "5000", "false", "8", "1,2,3", "40", "Global Font"
        }, "width-only effective");

        string laterAbsence = Task6TargetedOverride("{\"visibleWatermark\":{\"wmOutlineAlpha\":255}}", global, widthOnly);
        Assert(!Task6HasField(laterAbsence, "wmOutlineWidth"), "later absence retained stale width override");
        Task6AssertSmart(Task6Effective(laterAbsence, global), new string[] {
            "5000", "false", "2", "1,2,3", "255", "Global Font"
        }, "later-absence effective");

        string malformed = Task6TargetedOverride(
            "{\"visibleWatermark\":{\"wmOutlineWidth\":\"bad\",\"wmOutlineAlpha\":255," +
            "\"watermarkRefreshMs\":7000,\"wmOutline\":true,\"wmOutlineColorRgb\":\"4,5,6\"," +
            "\"fontFamily\":\"Valid Custom Font\"}}", global, widthOnly);
        AssertPolicyValue(malformed, "wmOutlineWidth", "8");
        Task6AssertSmart(Task6Effective(malformed, global), new string[] {
            "7000", "true", "8", "4,5,6", "255", "Valid Custom Font"
        }, "malformed-independent effective");
        string malformedWithoutPrevious = Task6TargetedOverride("{\"wmOutlineWidth\":\"bad\"}", global, "{}");
        Assert(!Task6HasField(malformedWithoutPrevious, "wmOutlineWidth"),
            "malformed width without a previous value became a default override");
        AssertPolicyValue(Task6Effective(malformedWithoutPrevious, global), "wmOutlineWidth", "2");
        string invalidPrevious = Task6TargetedOverride("{\"wmOutlineWidth\":\"bad\"}", global, "{\"wmOutlineWidth\":99}");
        Assert(!Task6HasField(invalidPrevious, "wmOutlineWidth"),
            "out-of-range previous width was clamped instead of rejected as invalid");
        AssertPolicyValue(Task6Effective(invalidPrevious, global), "wmOutlineWidth", "2");

        string emptyCurrent = Task6TargetedOverride("{\"visibleWatermark\":{\"wmOutlineWidth\":8}}", "", "{}");
        Assert(Occurrences(emptyCurrent, "\"wmOutlineWidth\"") == 1,
            "empty current flat duplicated the targeted width");
        for (int i = 0; i < inherited.Length; i++)
            Assert(!Task6HasField(emptyCurrent, inherited[i]),
                "empty current flat defeated sparse inheritance for " + inherited[i]);

        string invalidStored = "{\"watermarkRefreshMs\":999,\"wmOutline\":\"bad\",\"wmOutlineWidth\":99," +
            "\"wmOutlineColorRgb\":\"256,2,3\",\"wmOutlineAlpha\":999,\"fontFamily\":123}";
        Task6AssertSmart(Task6Effective(invalidStored, global), new string[] {
            "5000", "false", "2", "1,2,3", "40", "Global Font"
        }, "invalid stored effective fallback");
        Pass("Targeted_SparseAbsentMalformedAndValidFieldsAreIndependent");
    }

    private static void Targeted_EffectiveHashKvAndCachesChangeWithEveryNewField()
    {
        Task6ServerState state = Task6ServerState.Capture();
        try
        {
            string current = FlatPolicy(Task6Policy("5000", "false", "2", "9,8,7", "40", "Global Font"), "{}");
            state.Begin(current);
            string initial = Task6Policy("60000", "true", "8", "1,2,3", "255", "自定义 Contoso Font");
            string[] initialValues = new string[] { "60000", "true", "8", "1,2,3", "255", "自定义 Contoso Font" };
            Task6Upsert("pol-task6-cache", initial);
            object policy = Task6OnlyTargetedPolicy();
            Task6AssertSmart(Task6TargetedText(policy, "FlatJson"), initialValues, "initial override");
            Task6AssertSmart(Task6TargetedText(policy, "FlatBytes"), initialValues, "initial heartbeat cache");
            Task6AssertSmartKv(Task6TargetedText(policy, "KvBytes"), initialValues, "initial KV cache");

            string[] mutations = new string[] {
                Task6Policy("7000", "true", "8", "1,2,3", "255", "自定义 Contoso Font"),
                Task6Policy("60000", "false", "8", "1,2,3", "255", "自定义 Contoso Font"),
                Task6Policy("60000", "true", "7", "1,2,3", "255", "自定义 Contoso Font"),
                Task6Policy("60000", "true", "8", "", "255", "自定义 Contoso Font"),
                Task6Policy("60000", "true", "8", "1,2,3", "254", "自定义 Contoso Font"),
                Task6Policy("60000", "true", "8", "1,2,3", "255", "Another Unknown Font")
            };
            string[][] expected = new string[][] {
                new string[] { "7000", "true", "8", "1,2,3", "255", "自定义 Contoso Font" },
                new string[] { "60000", "false", "8", "1,2,3", "255", "自定义 Contoso Font" },
                new string[] { "60000", "true", "7", "1,2,3", "255", "自定义 Contoso Font" },
                new string[] { "60000", "true", "8", "", "255", "自定义 Contoso Font" },
                new string[] { "60000", "true", "8", "1,2,3", "254", "自定义 Contoso Font" },
                new string[] { "60000", "true", "8", "1,2,3", "255", "Another Unknown Font" }
            };
            for (int i = 0; i < mutations.Length; i++)
            {
                Task6Upsert("pol-task6-cache", initial);
                object before = Task6OnlyTargetedPolicy();
                string oldHash = Task6TargetedText(before, "Hash");
                int oldRev = (int)Task6TargetedMember(before, "Rev");
                Task6Upsert("pol-task6-cache", mutations[i]);
                object changed = Task6OnlyTargetedPolicy();
                string newHash = Task6TargetedText(changed, "Hash");
                Assert(newHash != oldHash, "effective hash did not change for mutation " + i);
                Assert((int)Task6TargetedMember(changed, "Rev") > oldRev, "revision did not advance for mutation " + i);
                string heartbeat = Task6TargetedText(changed, "FlatBytes");
                Assert(PolicyValue(heartbeat, "policyHash") == newHash, "heartbeat hash cache is stale for mutation " + i);
                Task6AssertSmart(Task6TargetedText(changed, "FlatJson"), expected[i], "override mutation " + i);
                Task6AssertSmart(heartbeat, expected[i], "heartbeat mutation " + i);
                Task6AssertSmartKv(Task6TargetedText(changed, "KvBytes"), expected[i], "KV mutation " + i);
            }
            Pass("Targeted_EffectiveHashKvAndCachesChangeWithEveryNewField");
        }
        finally { state.Restore(); }
    }

    private static void Schema_EndToEndFlatTargetedHeartbeatKvRestart()
    {
        Task6ServerState state = Task6ServerState.Capture();
        try
        {
            string current = FlatPolicy("{}", "{}");
            state.Begin(current);
            SchemaUiPoliciesJson = "[]";
            const string raw = "{\"id\":\"pol-task6-e2e\",\"name\":\"Task 6 E2E\",\"adaptivePerMonitor\":false," +
                "\"fontColor\":\"9,9,9\",\"visibleWatermark\":{\"watermarkRefreshMs\":60000,\"wmOutline\":true," +
                "\"wmOutlineWidth\":8,\"wmOutlineColorRgb\":\"\",\"wmOutlineAlpha\":255," +
                "\"fontFamily\":\"自定义 Contoso Font\",\"adaptivePerMonitor\":false,\"fontColor\":\"8,8,8\"}}";
            string[] expected = new string[] { "60000", "true", "8", "", "255", "自定义 Contoso Font" };
            SchemaSaveUiPolicy(raw);
            string flat = FlatPolicy(raw, current);
            Task6AssertSmart(flat, expected, "end-to-end canonical flat");
            Task6Upsert("pol-task6-e2e", raw);
            object policy = Task6OnlyTargetedPolicy();
            string overrideJson = Task6TargetedText(policy, "FlatJson");
            string effective = Task6Effective(overrideJson, current);
            string heartbeat = Task6TargetedText(policy, "FlatBytes");
            string kv = Task6TargetedText(policy, "KvBytes");
            Task6AssertSmart(overrideJson, expected, "end-to-end override");
            Task6AssertSmart(effective, expected, "end-to-end effective");
            Task6AssertSmart(heartbeat, expected, "end-to-end heartbeat");
            Task6AssertSmartKv(kv, expected, "end-to-end KV/HKLM text");
            AssertSingleCanonicalFields(heartbeat, kv);
            Assert(kv == PolicyKv(heartbeat), "cached KV differs from heartbeat-derived HKLM text");

            SchemaUiPoliciesJson = "[]";
            RequiredMethod("LoadUiPolicies", Type.EmptyTypes).Invoke(null, null);
            System.Collections.IList rawLoaded = SchemaUiPolicyObjects(SchemaUiPoliciesJson);
            Assert(rawLoaded.Count == 1, "raw end-to-end policy did not survive reload");
            Assert(((string)rawLoaded[0]).Contains("自定义 Contoso Font") &&
                ((string)rawLoaded[0]).Contains("\"wmOutlineColorRgb\":\"\""),
                "raw custom font or empty outline color was lost during reload");

            WriteStaticField("_targetedPolicies", Task6NewTargetedList());
            RequiredMethod("LoadTargetedPolicies", Type.EmptyTypes).Invoke(null, null);
            object reloaded = Task6OnlyTargetedPolicy();
            string reloadedHeartbeat = Task6TargetedText(reloaded, "FlatBytes");
            string reloadedKv = Task6TargetedText(reloaded, "KvBytes");
            Task6AssertSmart(Task6TargetedText(reloaded, "FlatJson"), expected, "restart override");
            Task6AssertSmart(reloadedHeartbeat, expected, "restart heartbeat");
            Task6AssertSmartKv(reloadedKv, expected, "restart KV/HKLM text");
            AssertSingleCanonicalFields(reloadedHeartbeat, reloadedKv);
            Pass("Schema_EndToEndFlatTargetedHeartbeatKvRestart");
        }
        finally { state.Restore(); }
    }

    internal sealed class TestEntry
    {
        internal readonly string Name;
        internal readonly string Suite;
        internal readonly Action Body;

        internal TestEntry(string name, string suite, Action body)
        {
            Name = name;
            Suite = suite;
            Body = body;
        }
    }

    internal static int SelectTests(IList<TestEntry> entries, string suite, List<TestEntry> selected)
    {
        bool all = suite == null || string.Equals(suite, "All", StringComparison.OrdinalIgnoreCase);
        for (int i = 0; i < entries.Count; i++)
        {
            if (all || string.Equals(entries[i].Suite, suite, StringComparison.OrdinalIgnoreCase))
                selected.Add(entries[i]);
        }
        return selected.Count == 0 ? 2 : 0;
    }

    private static List<TestEntry> CreateTests(string root)
    {
        List<TestEntry> tests = new List<TestEntry>();
        tests.Add(new TestEntry("Schema_LegacyPolicyReceivesOnlyApprovedDefaults", "Schema", delegate { Schema_LegacyPolicyReceivesOnlyApprovedDefaults(); }));
        tests.Add(new TestEntry("Schema_GlobalRangesAndWhitespaceAreCanonical", "Schema", delegate { Schema_GlobalRangesAndWhitespaceAreCanonical(); }));
        tests.Add(new TestEntry("Schema_MalformedGlobalNewFieldsDefaultIndependently", "Schema", delegate { Schema_MalformedGlobalNewFieldsDefaultIndependently(); }));
        tests.Add(new TestEntry("Schema_NestedFieldPrecedesFlatField", "Schema", delegate { Schema_NestedFieldPrecedesFlatField(); }));
        tests.Add(new TestEntry("Schema_CustomUnicodeFontRoundTripsVerbatim", "Schema", delegate { Schema_CustomUnicodeFontRoundTripsVerbatim(); }));
        tests.Add(new TestEntry("Schema_ForbiddenAliasesAreIgnored", "Schema", delegate { Schema_ForbiddenAliasesAreIgnored(); }));
        tests.Add(new TestEntry("Schema_AdaptiveScopePerfCanonicalDefaultsAndProjections", "Schema", delegate { Schema_AdaptiveScopePerfCanonicalDefaultsAndProjections(); }));
        tests.Add(new TestEntry("Targeted_AdaptiveScopePerfOverrideInheritAndHashPerKey", "Targeted", delegate { Targeted_AdaptiveScopePerfOverrideInheritAndHashPerKey(); }));
        tests.Add(new TestEntry("Schema_KvEmitsAllFieldsAndExplicitEmptyOutlineReset", "Schema", delegate { Schema_KvEmitsAllFieldsAndExplicitEmptyOutlineReset(); }));
        tests.Add(new TestEntry("Targeted_SparseAbsentMalformedAndValidFieldsAreIndependent", "Targeted", delegate { Targeted_SparseAbsentMalformedAndValidFieldsAreIndependent(); }));
        tests.Add(new TestEntry("Targeted_EffectiveHashKvAndCachesChangeWithEveryNewField", "Targeted", delegate { Targeted_EffectiveHashKvAndCachesChangeWithEveryNewField(); }));
        tests.Add(new TestEntry("Schema_EndToEndFlatTargetedHeartbeatKvRestart", "Schema", delegate { Schema_EndToEndFlatTargetedHeartbeatKvRestart(); }));
        tests.Add(new TestEntry("MetadataWriterProducesCompleteSidecar", "Evidence", delegate { MetadataWriterProducesCompleteSidecar(root); }));
        tests.Add(new TestEntry("UploadMetadataUsesHeartbeatAndCiphertext", "Evidence", delegate { UploadMetadataUsesHeartbeatAndCiphertext(root); }));
        tests.Add(new TestEntry("RetentionDeletesOnlyExpiredEvidence", "Evidence", delegate { RetentionDeletesOnlyExpiredEvidence(root); }));
        tests.Add(new TestEntry("QuotaStillDeletesOldestFirst", "Evidence", delegate { QuotaStillDeletesOldestFirst(root); }));
        tests.Add(new TestEntry("ConcurrentTrimsDoNotOverdelete", "Evidence", delegate { ConcurrentTrimsDoNotOverdelete(root); }));
        tests.Add(new TestEntry("DuplicateUploadRefreshesRetention", "Evidence", delegate { DuplicateUploadRefreshesRetention(root); }));
        tests.Add(new TestEntry("ServerEvidenceDefaultsAre20GiBAnd90Days", "Evidence", delegate { ServerEvidenceDefaultsAre20GiBAnd90Days(); }));
        tests.Add(new TestEntry("ServerEvidenceEnvironmentOverridesApply", "Evidence", delegate { ServerEvidenceEnvironmentOverridesApply(); }));
        tests.Add(new TestEntry("InvalidServerEvidenceEnvironmentFallsBack", "Evidence", delegate { InvalidServerEvidenceEnvironmentFallsBack(); }));
        tests.Add(new TestEntry("ZeroServerEvidenceDaysDisablesOnlyAgeCleanup", "Evidence", delegate { ZeroServerEvidenceDaysDisablesOnlyAgeCleanup(root); }));
        tests.Add(new TestEntry("OverRangeServerEvidenceDaysFallBackWithoutSkippingQuota", "Evidence", delegate { OverRangeServerEvidenceDaysFallBackWithoutSkippingQuota(root); }));
        tests.Add(new TestEntry("SaveUiPoliciesRejectsEmptyIdPartialRecord", "Policy", delegate { SaveUiPoliciesRejectsEmptyIdPartialRecord(); }));
        tests.Add(new TestEntry("SaveUiPoliciesRemovesHistoricalEmptyIds", "Policy", delegate { SaveUiPoliciesRemovesHistoricalEmptyIds(); }));
        tests.Add(new TestEntry("SaveUiPoliciesStillUpsertsFullPoliciesById", "Policy", delegate { SaveUiPoliciesStillUpsertsFullPoliciesById(); }));
        WatchV1ServerTests.Register(tests);
        OrgPolicyTests.Register(tests);
        return tests;
    }

    public static int Main(string[] args)
    {
        string root = null;
        string suite = "All";
        bool suiteSeen = false;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--suite")
            {
                if (suiteSeen || i + 1 >= args.Length)
                {
                    Console.WriteLine("Usage: EvidenceServerTests.exe [data-root] [--suite <name>]");
                    return 2;
                }
                suiteSeen = true;
                suite = args[++i];
            }
            else if (args[i].StartsWith("-", StringComparison.Ordinal))
            {
                Console.WriteLine("Unknown option: " + args[i]);
                return 2;
            }
            else if (root == null)
            {
                root = args[i];
            }
            else
            {
                Console.WriteLine("Unexpected argument: " + args[i]);
                return 2;
            }
        }
        if (root == null)
            root = Path.Combine(Path.GetTempPath(), "netguard-evidence-tests-" + Guid.NewGuid().ToString("N"));

        List<TestEntry> tests = CreateTests(root);
        List<TestEntry> selected = new List<TestEntry>();
        if (SelectTests(tests, suite, selected) != 0)
        {
            Console.WriteLine("Unknown suite or zero matching tests: " + suite);
            return 2;
        }

        Directory.CreateDirectory(root);
        Environment.SetEnvironmentVariable("NG_DATA_ROOT", root);
        for (int i = 0; i < selected.Count; i++) Run(selected[i].Body);
        Console.WriteLine("EVIDENCE_TESTS=" + _passed + " FAILURES=" + _failed);
        return _failed == 0 ? 0 : 1;
    }
}
